const crypto = require("node:crypto");
const { createClient } = require("@supabase/supabase-js");
const Eligibility = require("../eligibility");
const COUNTRIES = require("../countries");

const CAPACITY = 64;
const SESSION_COOKIE = "snap_wr_admin";
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const MAX_BODY_BYTES = 16_384;
const GENERIC_SAVE_MESSAGE = "Registration could not be completed.";
const CAPACITY_MESSAGE = "რეგისტრაციის ადგილები სრულად შევსებულია";

const registerAttempts = new Map();
const loginAttempts = new Map();
const idempotency = new Map();

function getSupabase() {
  const url = String(process.env.SUPABASE_URL || "").replace(/\/$/, "");
  const secretKey = process.env.SUPABASE_SECRET_KEY || "";
  if (!url || !secretKey) return null;
  return createClient(url, secretKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

function securityHeaders(req, extra = {}) {
  const headers = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com",
      "img-src 'self' data:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; "),
    "Cache-Control": "no-store",
    ...extra,
  };
  const forwardedProto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim();
  if (forwardedProto === "https" || req.socket?.encrypted) {
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
  }
  return headers;
}

function send(res, req, status, body, headers = {}) {
  for (const [key, value] of Object.entries(securityHeaders(req, headers))) {
    res.setHeader(key, value);
  }
  res.statusCode = status;
  res.end(body);
}

function sendJson(res, req, status, payload, headers = {}) {
  send(res, req, status, JSON.stringify(payload), {
    "Content-Type": "application/json; charset=utf-8",
    ...headers,
  });
}

function allowedOrigins(req) {
  const configured = String(process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  if (configured.length) return configured;
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
  if (!host) return [];
  const protocol = String(req.headers["x-forwarded-proto"] || "https").split(",")[0].trim();
  return [`${protocol}://${host}`, `https://${host}`, `http://${host}`];
}

function originAllowed(req) {
  const allowed = allowedOrigins(req);
  const origin = String(req.headers.origin || "").trim();
  if (origin) return allowed.includes(origin);
  const referer = String(req.headers.referer || "").trim();
  if (!referer) return true;
  try {
    return allowed.includes(new URL(referer).origin);
  } catch {
    return false;
  }
}

function sanitizeText(value, maxLength) {
  return String(value || "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
}

function sanitizeSearch(value) {
  return sanitizeText(value, 120).replace(/[,.()"'\\%*]/g, " ");
}

function isValidEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value);
}

function isValidPhone(value) {
  const digits = String(value).replace(/\D/g, "");
  return digits.length >= 8 && digits.length <= 15;
}

function isValidDate(value) {
  const parsed = Eligibility.parseIsoDate(value);
  if (!parsed || parsed.year < 1920) return false;
  const todayInGeorgia = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Tbilisi",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
  const candidate = `${String(parsed.year).padStart(4, "0")}-${String(parsed.month).padStart(2, "0")}-${String(parsed.day).padStart(2, "0")}`;
  return candidate <= todayInGeorgia;
}

function allowedCitizenship(value) {
  if (Eligibility.isRussianCitizenship(value)) return true;
  return COUNTRIES.includes(value);
}

function validatePayload(payload) {
  const errors = {};
  const source = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
  const fullName = sanitizeText(source.fullName, 120);
  const phone = sanitizeText(source.phone, 32);
  const email = sanitizeText(source.email, 254).toLowerCase();
  const dateOfBirth = sanitizeText(source.dateOfBirth, 10);
  const citizenship = sanitizeText(source.citizenship, 80);
  const gender = sanitizeText(source.gender, 16);

  if (fullName.length < 2) errors.fullName = "Please enter your full name.";
  if (!isValidPhone(phone)) errors.phone = "Please enter a valid phone number.";
  if (!isValidEmail(email)) errors.email = "Please enter a valid email address.";
  if (!isValidDate(dateOfBirth)) errors.dateOfBirth = "Please enter a valid date of birth.";
  if (!citizenship) errors.citizenship = "Please select your citizenship.";
  else if (!allowedCitizenship(citizenship)) errors.citizenship = "Please select your citizenship.";
  if (gender !== "Female" && gender !== "Male") errors.gender = "Please select your gender.";

  const eligibility = Eligibility.evaluateEligibility({ dateOfBirth, citizenship });
  return {
    errors,
    eligibility,
    record: {
      fullName,
      phone,
      email,
      dateOfBirth,
      citizenship: Eligibility.isRussianCitizenship(citizenship) ? "Russia" : citizenship,
      gender,
    },
  };
}

async function readJsonBody(req) {
  if (req.body !== undefined) {
    const body = req.body;
    const bodySize = Buffer.isBuffer(body)
      ? body.length
      : typeof body === "string"
        ? Buffer.byteLength(body, "utf8")
        : Buffer.byteLength(JSON.stringify(body ?? {}), "utf8");
    if (bodySize > MAX_BODY_BYTES) throw new Error("payload_too_large");
    if (body && typeof body === "object" && !Buffer.isBuffer(body)) {
      if (Array.isArray(body)) throw new Error("invalid_json");
      return body;
    }
    if (typeof body === "string") return parseJsonObject(body);
    if (Buffer.isBuffer(body)) return parseJsonObject(body.toString("utf8"));
  }

  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new Error("payload_too_large");
    chunks.push(Buffer.from(chunk));
  }
  return parseJsonObject(Buffer.concat(chunks).toString("utf8"));
}

function parseJsonObject(raw) {
  const parsed = JSON.parse(raw || "{}");
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("invalid_json");
  }
  return parsed;
}

function parseCookies(req) {
  return String(req.headers.cookie || "").split(";").reduce((cookies, part) => {
    const index = part.indexOf("=");
    if (index < 0) return cookies;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = "";
    }
    return cookies;
  }, {});
}

function safeEqualText(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function sessionSecret() {
  const secret = String(process.env.SESSION_SECRET || "");
  return Buffer.byteLength(secret, "utf8") >= 32 ? secret : "";
}

function signSession(payload, secret) {
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.createHmac("sha256", secret).update(encoded).digest("base64url");
  return `${encoded}.${signature}`;
}

function verifySession(req) {
  const secret = sessionSecret();
  if (!secret) return false;
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [encoded, signature] = parts;
  const expected = crypto.createHmac("sha256", secret).update(encoded).digest("base64url");
  if (!safeEqualText(signature, expected)) return false;
  try {
    const payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    return Boolean(payload && Number.isInteger(payload.exp) && payload.exp > Math.floor(Date.now() / 1000));
  } catch {
    return false;
  }
}

function sessionCookie(req, token, maxAgeSeconds) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (process.env.NODE_ENV === "production" || process.env.VERCEL_ENV === "production") {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function clientIp(req) {
  const forwarded = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return forwarded || req.socket?.remoteAddress || "unknown";
}

function hitLimit(store, key, windowMs, max) {
  const now = Date.now();
  const entry = store.get(key);
  if (!entry || now - entry.startedAt > windowMs) {
    store.set(key, { startedAt: now, count: 1 });
    return false;
  }
  entry.count += 1;
  return entry.count > max;
}

function tooManyLogins(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry) return false;
  if (Date.now() - entry.startedAt > 15 * 60 * 1000) {
    loginAttempts.delete(ip);
    return false;
  }
  return entry.count >= 8;
}

function recordLoginFailure(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry || Date.now() - entry.startedAt > 15 * 60 * 1000) {
    loginAttempts.set(ip, { startedAt: Date.now(), count: 1 });
  } else {
    entry.count += 1;
  }
}

function mapRow(row) {
  return {
    id: row.id,
    fullName: row.full_name || row.fullName,
    phone: row.phone || row.phone_number,
    email: row.email,
    dateOfBirth: row.date_of_birth || row.dateOfBirth,
    citizenship: row.citizenship,
    gender: row.gender,
    registeredAt: row.registered_at || row.created_at,
    status: row.status || row.registration_status,
  };
}

function classifySupabaseError(error) {
  const message = `${error?.message || ""} ${error?.details || ""} ${error?.hint || ""} ${error?.code || ""}`;
  const classified = new Error("save_failed");
  if (message.includes("capacity_full")) classified.code = "capacity_full";
  else if (message.includes("ineligible")) classified.code = "ineligible";
  else if (
    message.includes("duplicate") ||
    message.includes("tournament_registrations_email_key") ||
    message.includes("23505")
  ) classified.code = "duplicate";
  return classified;
}

async function confirmedCount(supabase) {
  const { data, error } = await supabase.rpc("confirmed_registration_count");
  if (error) throw new Error("count_failed");
  return Number(data) || 0;
}

function capacitySnapshot(taken) {
  const remaining = Math.max(CAPACITY - taken, 0);
  return {
    ok: true,
    taken,
    remaining,
    capacity: CAPACITY,
    full: taken >= CAPACITY,
    status: taken >= CAPACITY ? "FULL" : "OPEN",
  };
}

function publicCapacity(taken) {
  return { ok: true, full: taken >= CAPACITY };
}

async function findByEmail(supabase, email) {
  const { data, error } = await supabase
    .from("tournament_registrations")
    .select("id")
    .eq("email", email)
    .limit(1);
  if (error) throw new Error("lookup_failed");
  return Array.isArray(data) && data[0] ? data[0] : null;
}

async function insertRegistration(supabase, record) {
  const { error } = await supabase.rpc("register_participant", {
    p_full_name: record.fullName,
    p_phone_number: record.phone,
    p_email: record.email,
    p_date_of_birth: record.dateOfBirth,
    p_citizenship: record.citizenship,
    p_gender: record.gender,
  });
  if (error) throw classifySupabaseError(error);
}

function parseFilters(url) {
  return {
    q: sanitizeSearch(url.searchParams.get("q") || ""),
    citizenship: sanitizeText(url.searchParams.get("citizenship") || "", 80),
    from: sanitizeText(url.searchParams.get("from") || "", 10),
    to: sanitizeText(url.searchParams.get("to") || "", 10),
    sort: sanitizeText(url.searchParams.get("sort") || "", 20),
  };
}

async function listRegistrations(supabase, filters = {}) {
  let query = supabase
    .from("tournament_registrations")
    .select("*")
    .eq("registration_status", "confirmed")
    .order(filters.sort === "name" ? "full_name" : "created_at", {
      ascending: filters.sort === "name",
    });

  if (filters.citizenship) query = query.eq("citizenship", filters.citizenship);
  if (filters.from) query = query.gte("created_at", `${filters.from}T00:00:00.000Z`);
  if (filters.to) query = query.lte("created_at", `${filters.to}T23:59:59.999Z`);
  if (filters.q) {
    query = query.or(`full_name.ilike.%${filters.q}%,phone_number.ilike.%${filters.q}%,email.ilike.%${filters.q}%`);
  }

  const { data, error } = await query;
  if (error) throw new Error("list_failed");
  return (Array.isArray(data) ? data : []).map(mapRow);
}

function csvEscape(value) {
  let text = String(value ?? "");
  // Prevent spreadsheet formula execution for user-submitted text fields.
  if (/^[\\s]*[=+@\\-]/.test(text)) text = `'${text}`;
  if (/[",\\n\\r]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

function toCsv(records) {
  const header = [
    "#", "Full Name", "Phone Number", "Email", "Date of Birth",
    "Citizenship", "Gender", "Registration Date", "Registration Status",
  ];
  const lines = [header.join(",")];
  records.forEach((record, index) => {
    lines.push([
      index + 1, record.fullName, record.phone, record.email, record.dateOfBirth,
      record.citizenship, record.gender, record.registeredAt, record.status,
    ].map(csvEscape).join(","));
  });
  return `\uFEFF${lines.join("\r\n")}`;
}

function xmlEscape(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function toExcel(records) {
  const rows = records.map((record, index) => `
      <Row>
        <Cell><Data ss:Type="Number">${index + 1}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.fullName)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.phone)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.email)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.dateOfBirth)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.citizenship)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.gender)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.registeredAt)}</Data></Cell>
        <Cell><Data ss:Type="String">${xmlEscape(record.status)}</Data></Cell>
      </Row>`).join("");

  return `<?xml version="1.0"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
 xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <Worksheet ss:Name="Registrations">
    <Table>
      <Row>
        <Cell><Data ss:Type="String">#</Data></Cell>
        <Cell><Data ss:Type="String">Full Name</Data></Cell>
        <Cell><Data ss:Type="String">Phone Number</Data></Cell>
        <Cell><Data ss:Type="String">Email</Data></Cell>
        <Cell><Data ss:Type="String">Date of Birth</Data></Cell>
        <Cell><Data ss:Type="String">Citizenship</Data></Cell>
        <Cell><Data ss:Type="String">Gender</Data></Cell>
        <Cell><Data ss:Type="String">Registration Date</Data></Cell>
        <Cell><Data ss:Type="String">Registration Status</Data></Cell>
      </Row>
      ${rows}
    </Table>
  </Worksheet>
</Workbook>`;
}

function requireAdmin(req, res) {
  if (verifySession(req)) return true;
  sendJson(res, req, 401, { ok: false, message: "Authentication required." });
  return false;
}

function isValidDateFilter(value) {
  return !value || /^\d{4}-\d{2}-\d{2}$/.test(value);
}

async function handler(req, res) {
  const method = String(req.method || "GET").toUpperCase();
  const url = new URL(req.url || "/", `https://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;
  const supabase = getSupabase();

  try {
    if (!pathname.startsWith("/api/")) {
      sendJson(res, req, 404, { ok: false, message: "Not found." });
      return;
    }

    if (!originAllowed(req)) {
      sendJson(res, req, 403, { ok: false, message: "Request blocked." });
      return;
    }

    if (method === "POST" && pathname === "/api/registrations") {
      if (!supabase) {
        sendJson(res, req, 503, { ok: false, message: "Registration service is not configured." });
        return;
      }
      const ip = clientIp(req);
      if (hitLimit(registerAttempts, ip, 10 * 60 * 1000, 12)) {
        sendJson(res, req, 429, { ok: false, message: "Too many registration attempts. Try again later." });
        return;
      }

      let payload;
      try {
        payload = await readJsonBody(req);
      } catch (error) {
        const status = error.message === "payload_too_large" ? 413 : 400;
        sendJson(res, req, status, { ok: false, message: "Invalid registration request." });
        return;
      }

      const { errors, eligibility, record } = validatePayload(payload);
      if (Object.keys(errors).length) {
        sendJson(res, req, 400, { ok: false, errors });
        return;
      }
      if (!eligibility.eligible) {
        sendJson(res, req, 403, {
          ok: false,
          code: "ineligible",
          message: Eligibility.REJECTION_MESSAGE,
        });
        return;
      }

      const idempotencyKey = sanitizeText(req.headers["idempotency-key"] || "", 80);
      if (idempotencyKey && idempotency.has(idempotencyKey)) {
        const cached = idempotency.get(idempotencyKey);
        if (cached.expiresAt > Date.now()) {
          sendJson(res, req, 200, { ok: true, full: (await confirmedCount(supabase)) >= CAPACITY });
          return;
        }
        idempotency.delete(idempotencyKey);
      }

      try {
        if (await findByEmail(supabase, record.email)) {
          sendJson(res, req, 409, { ok: false, code: "duplicate", message: GENERIC_SAVE_MESSAGE });
          return;
        }
        await insertRegistration(supabase, record);
        if (idempotencyKey) {
          idempotency.set(idempotencyKey, { expiresAt: Date.now() + 10 * 60 * 1000 });
          if (idempotency.size > 200) idempotency.delete(idempotency.keys().next().value);
        }
        sendJson(res, req, 201, { ok: true, full: (await confirmedCount(supabase)) >= CAPACITY });
      } catch (error) {
        if (error.code === "capacity_full") {
          sendJson(res, req, 409, { ok: false, code: "capacity_full", message: CAPACITY_MESSAGE });
        } else if (error.code === "ineligible") {
          sendJson(res, req, 403, { ok: false, code: "ineligible", message: Eligibility.REJECTION_MESSAGE });
        } else if (error.code === "duplicate") {
          sendJson(res, req, 409, { ok: false, code: "duplicate", message: GENERIC_SAVE_MESSAGE });
        } else {
          console.error("Registration save failed");
          sendJson(res, req, 500, { ok: false, message: "Registration could not be saved." });
        }
      }
      return;
    }

    if (method === "GET" && pathname === "/api/health") {
      if (!supabase) {
        sendJson(res, req, 503, { ok: false });
        return;
      }
      try {
        await confirmedCount(supabase);
        sendJson(res, req, 200, { ok: true });
      } catch {
        sendJson(res, req, 500, { ok: false });
      }
      return;
    }

    if (method === "GET" && pathname === "/api/capacity") {
      if (!supabase) {
        sendJson(res, req, 503, { ok: false, message: "Capacity could not be loaded." });
        return;
      }
      try {
        sendJson(res, req, 200, publicCapacity(await confirmedCount(supabase)));
      } catch {
        sendJson(res, req, 500, { ok: false, message: "Capacity could not be loaded." });
      }
      return;
    }

    if (method === "GET" && pathname === "/api/registrations") {
      sendJson(res, req, 401, { ok: false, message: "Authentication required." });
      return;
    }

    if (method === "POST" && pathname === "/api/admin/login") {
      const adminPassword = String(process.env.ADMIN_PASSWORD || "");
      const secret = sessionSecret();
      if (!adminPassword || !secret) {
        sendJson(res, req, 503, { ok: false, message: "Admin authentication is not configured." });
        return;
      }
      const ip = clientIp(req);
      if (tooManyLogins(ip)) {
        sendJson(res, req, 429, { ok: false, message: "Too many login attempts. Try again later." });
        return;
      }
      let payload;
      try {
        payload = await readJsonBody(req);
      } catch {
        sendJson(res, req, 400, { ok: false, message: "Invalid login request." });
        return;
      }
      const password = String(payload.password || "");
      if (!password || !safeEqualText(password, adminPassword)) {
        recordLoginFailure(ip);
        sendJson(res, req, 401, { ok: false, message: "Invalid password." });
        return;
      }
      loginAttempts.delete(ip);
      const now = Math.floor(Date.now() / 1000);
      const token = signSession({
        iat: now,
        exp: now + SESSION_TTL_SECONDS,
        nonce: crypto.randomBytes(16).toString("base64url"),
      }, secret);
      sendJson(res, req, 200, { ok: true }, {
        "Set-Cookie": sessionCookie(req, token, SESSION_TTL_SECONDS),
      });
      return;
    }

    if (method === "POST" && pathname === "/api/admin/logout") {
      sendJson(res, req, 200, { ok: true }, {
        "Set-Cookie": sessionCookie(req, "", 0),
      });
      return;
    }

    if (method === "GET" && pathname === "/api/admin/session") {
      sendJson(res, req, 200, { ok: true, authenticated: verifySession(req) });
      return;
    }

    if (method === "GET" && pathname === "/api/admin/registrations") {
      if (!requireAdmin(req, res)) return;
      if (!supabase) {
        sendJson(res, req, 503, { ok: false, message: "Registration service is not configured." });
        return;
      }
      const filters = parseFilters(url);
      if (!isValidDateFilter(filters.from) || !isValidDateFilter(filters.to)) {
        sendJson(res, req, 400, { ok: false, message: "Invalid date filter." });
        return;
      }
      try {
        const records = await listRegistrations(supabase, filters);
        const taken = await confirmedCount(supabase);
        sendJson(res, req, 200, {
          ok: true,
          total: records.length,
          records,
          capacity: capacitySnapshot(taken),
        });
      } catch {
        sendJson(res, req, 500, { ok: false, message: "Registrations could not be loaded." });
      }
      return;
    }

    if (method === "GET" && (
      pathname === "/api/admin/export.csv" ||
      pathname === "/api/admin/export.xls"
    )) {
      if (!requireAdmin(req, res)) return;
      if (!supabase) {
        sendJson(res, req, 503, { ok: false, message: "Registration service is not configured." });
        return;
      }
      const filters = parseFilters(url);
      if (!isValidDateFilter(filters.from) || !isValidDateFilter(filters.to)) {
        sendJson(res, req, 400, { ok: false, message: "Invalid date filter." });
        return;
      }
      try {
        const records = await listRegistrations(supabase, filters);
        if (pathname.endsWith(".csv")) {
          send(res, req, 200, toCsv(records), {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": 'attachment; filename="tournament-registrations.csv"',
          });
        } else {
          send(res, req, 200, toExcel(records), {
            "Content-Type": "application/vnd.ms-excel; charset=utf-8",
            "Content-Disposition": 'attachment; filename="tournament-registrations.xls"',
          });
        }
      } catch {
        sendJson(res, req, 500, { ok: false, message: "Export could not be generated." });
      }
      return;
    }

    sendJson(res, req, 404, { ok: false, message: "Not found." });
  } catch {
    if (!res.headersSent) {
      sendJson(res, req, 500, { ok: false, message: "Request failed." });
    }
  }
}

module.exports = handler;