const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { DatabaseSync } = require("node:sqlite");
const Eligibility = require("./eligibility");
const COUNTRIES = require("./countries");

const PORT = Number(process.env.PORT) || 5188;
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "tournament.sqlite");
const LEGACY_JSON = path.join(DATA_DIR, "registrations.json");
const ADMIN_HASH_FILE = path.join(DATA_DIR, "admin-auth.json");
const ADMIN_PASSWORD_FILE = path.join(DATA_DIR, "admin-password.txt");
const SESSION_COOKIE = "snap_wr_admin";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 8;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".webp": "image/webp",
};

const PUBLIC_FILES = new Set([
  "index.html",
  "admin.html",
  "styles.css",
  "admin.css",
  "app.js",
  "admin.js",
  "i18n.js",
  "countries.js",
  "eligibility.js",
]);

const sessions = new Map();
const loginAttempts = new Map();
const idempotency = new Map();

fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS tournament_registrations (
    id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    date_of_birth TEXT NOT NULL,
    citizenship TEXT NOT NULL,
    gender TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'registered'
  );
  CREATE INDEX IF NOT EXISTS idx_registrations_name ON tournament_registrations (full_name);
  CREATE INDEX IF NOT EXISTS idx_registrations_phone ON tournament_registrations (phone);
  CREATE INDEX IF NOT EXISTS idx_registrations_citizenship ON tournament_registrations (citizenship);
  CREATE INDEX IF NOT EXISTS idx_registrations_registered_at ON tournament_registrations (registered_at);
`);

function send(res, status, body, headers = {}) {
  res.writeHead(status, {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    ...headers,
  });
  res.end(body);
}

function sendJson(res, status, payload, headers = {}) {
  send(res, status, JSON.stringify(payload), {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers,
  });
}

function sanitizeText(value, maxLength) {
  return String(value || "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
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
  if (!parsed) return false;
  const date = new Date(parsed.year, parsed.month - 1, parsed.day);
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  return date <= today && parsed.year >= 1920;
}

function allowedCitizenship(value) {
  if (Eligibility.isRussianCitizenship(value)) return true;
  return COUNTRIES.includes(value);
}

function validatePayload(payload) {
  const errors = {};
  const fullName = sanitizeText(payload.fullName, 120);
  const phone = sanitizeText(payload.phone, 32);
  const email = sanitizeText(payload.email, 254).toLowerCase();
  const dateOfBirth = sanitizeText(payload.dateOfBirth, 10);
  const citizenship = sanitizeText(payload.citizenship, 80);
  const gender = sanitizeText(payload.gender, 16);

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
      id: `reg_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
      fullName,
      phone,
      email,
      dateOfBirth,
      citizenship: Eligibility.isRussianCitizenship(citizenship) ? "Russia" : citizenship,
      gender,
      registeredAt: new Date().toISOString(),
      status: "registered",
    },
  };
}

function collectBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => {
      chunks.push(chunk);
      if (Buffer.concat(chunks).length > 1_000_000) {
        reject(new Error("Payload too large"));
      }
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  return header.split(";").reduce((cookies, part) => {
    const index = part.indexOf("=");
    if (index === -1) return cookies;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    cookies[key] = decodeURIComponent(value);
    return cookies;
  }, {});
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return { salt, hash };
}

function verifyPassword(password, salt, hash) {
  const computed = crypto.scryptSync(password, salt, 64);
  const stored = Buffer.from(hash, "hex");
  return stored.length === computed.length && crypto.timingSafeEqual(stored, computed);
}

function ensureAdminAuth() {
  const envPassword = process.env.ADMIN_PASSWORD;
  if (envPassword) {
    const hashed = hashPassword(envPassword);
    return hashed;
  }

  if (fs.existsSync(ADMIN_HASH_FILE)) {
    return JSON.parse(fs.readFileSync(ADMIN_HASH_FILE, "utf8"));
  }

  const password = crypto.randomBytes(9).toString("base64url");
  const hashed = hashPassword(password);
  fs.writeFileSync(ADMIN_HASH_FILE, JSON.stringify(hashed, null, 2));
  fs.writeFileSync(
    ADMIN_PASSWORD_FILE,
    `SNAP × WHITE RABBIT admin password\n${password}\nOpen http://localhost:${PORT}/admin\n`,
    { mode: 0o600 }
  );
  console.log(`Admin password saved to data/admin-password.txt`);
  return hashed;
}

const adminAuth = ensureAdminAuth();

function migrateLegacyRegistrations() {
  const count = db.prepare("SELECT COUNT(*) AS total FROM tournament_registrations").get().total;
  if (count > 0 || !fs.existsSync(LEGACY_JSON)) return;

  let records = [];
  try {
    const parsed = JSON.parse(fs.readFileSync(LEGACY_JSON, "utf8"));
    records = Array.isArray(parsed) ? parsed : [];
  } catch {
    records = [];
  }

  const insert = db.prepare(`
    INSERT OR IGNORE INTO tournament_registrations (
      id, full_name, phone, email, date_of_birth, citizenship, gender, registered_at, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const item of records) {
    if (!item || !item.email) continue;
    insert.run(
      item.id || `reg_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
      sanitizeText(item.fullName, 120),
      sanitizeText(item.phone, 32),
      sanitizeText(item.email, 254).toLowerCase(),
      sanitizeText(item.dateOfBirth, 10),
      sanitizeText(item.citizenship, 80),
      item.gender === "Male" ? "Male" : "Female",
      item.submittedAt || item.registeredAt || new Date().toISOString(),
      "registered"
    );
  }
}

migrateLegacyRegistrations();

function mapRow(row) {
  return {
    id: row.id,
    fullName: row.full_name,
    phone: row.phone,
    email: row.email,
    dateOfBirth: row.date_of_birth,
    citizenship: row.citizenship,
    gender: row.gender,
    registeredAt: row.registered_at,
    status: row.status,
  };
}

function listRegistrations(filters = {}) {
  const clauses = ["status = 'registered'"];
  const params = [];

  if (filters.q) {
    clauses.push("(full_name LIKE ? OR phone LIKE ? OR email LIKE ?)");
    const like = `%${filters.q}%`;
    params.push(like, like, like);
  }
  if (filters.citizenship) {
    clauses.push("citizenship = ?");
    params.push(filters.citizenship);
  }
  if (filters.from) {
    clauses.push("registered_at >= ?");
    params.push(`${filters.from}T00:00:00.000Z`);
  }
  if (filters.to) {
    clauses.push("registered_at <= ?");
    params.push(`${filters.to}T23:59:59.999Z`);
  }

  const rows = db
    .prepare(
      `SELECT * FROM tournament_registrations WHERE ${clauses.join(" AND ")} ORDER BY registered_at DESC`
    )
    .all(...params);
  return rows.map(mapRow);
}

function insertRegistration(record) {
  db.prepare(
    `INSERT INTO tournament_registrations (
      id, full_name, phone, email, date_of_birth, citizenship, gender, registered_at, status
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    record.id,
    record.fullName,
    record.phone,
    record.email,
    record.dateOfBirth,
    record.citizenship,
    record.gender,
    record.registeredAt,
    record.status
  );
}

function findByEmail(email) {
  return db.prepare("SELECT id FROM tournament_registrations WHERE email = ?").get(email);
}

function createSession() {
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, { expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function getSession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  session.expiresAt = Date.now() + SESSION_TTL_MS;
  return session;
}

function sessionCookie(token, maxAgeSeconds) {
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

function clientIp(req) {
  return req.socket.remoteAddress || "unknown";
}

function tooManyLogins(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry) return false;
  if (Date.now() - entry.startedAt > LOGIN_WINDOW_MS) {
    loginAttempts.delete(ip);
    return false;
  }
  return entry.count >= LOGIN_MAX_ATTEMPTS;
}

function recordLoginFailure(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry || Date.now() - entry.startedAt > LOGIN_WINDOW_MS) {
    loginAttempts.set(ip, { startedAt: Date.now(), count: 1 });
    return;
  }
  entry.count += 1;
}

function requireAdmin(req, res) {
  if (getSession(req)) return true;
  sendJson(res, 401, { ok: false, message: "Authentication required." });
  return false;
}

function csvEscape(value) {
  const text = String(value ?? "");
  if (/[",\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

function toCsv(records) {
  const header = [
    "#",
    "Full Name",
    "Phone Number",
    "Email",
    "Date of Birth",
    "Citizenship",
    "Gender",
    "Registration Date",
    "Registration Status",
  ];
  const lines = [header.join(",")];
  records.forEach((record, index) => {
    lines.push(
      [
        index + 1,
        record.fullName,
        record.phone,
        record.email,
        record.dateOfBirth,
        record.citizenship,
        record.gender,
        record.registeredAt,
        record.status,
      ]
        .map(csvEscape)
        .join(",")
    );
  });
  return `\uFEFF${lines.join("\n")}`;
}

function xmlEscape(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toExcel(records) {
  const rows = records
    .map(
      (record, index) => `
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
      </Row>`
    )
    .join("");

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

function resolveStaticPath(urlPath) {
  const relative = urlPath === "/" ? "/index.html" : urlPath === "/admin" ? "/admin.html" : urlPath;
  const publicRoot = path.join(ROOT, "public");
  const publicPath = path.normalize(path.join(publicRoot, relative));

  if (publicPath.startsWith(publicRoot) && fs.existsSync(publicPath) && fs.statSync(publicPath).isFile()) {
    return publicPath;
  }

  const fileName = path.basename(relative);
  if (relative === `/${fileName}` && PUBLIC_FILES.has(fileName)) {
    const rootPath = path.join(ROOT, fileName);
    if (fs.existsSync(rootPath) && fs.statSync(rootPath).isFile()) return rootPath;
  }

  return null;
}

function serveStatic(req, res) {
  const urlPath = decodeURIComponent((req.url || "/").split("?")[0]);
  const filePath = resolveStaticPath(urlPath);

  if (!filePath) {
    send(res, 404, "Not found");
    return;
  }

  fs.readFile(filePath, (error, data) => {
    if (error) {
      send(res, 404, "Not found");
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    send(res, 200, data, { "Content-Type": MIME[ext] || "application/octet-stream" });
  });
}

function parseFilters(url) {
  return {
    q: sanitizeText(url.searchParams.get("q") || "", 120),
    citizenship: sanitizeText(url.searchParams.get("citizenship") || "", 80),
    from: sanitizeText(url.searchParams.get("from") || "", 10),
    to: sanitizeText(url.searchParams.get("to") || "", 10),
  };
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  if (req.method === "POST" && pathname === "/api/registrations") {
    try {
      const raw = await collectBody(req);
      const payload = JSON.parse(raw || "{}");
      const { errors, eligibility, record } = validatePayload(payload);

      if (Object.keys(errors).length) {
        sendJson(res, 400, { ok: false, errors });
        return;
      }

      if (!eligibility.eligible) {
        sendJson(res, 403, {
          ok: false,
          code: "ineligible",
          message: Eligibility.REJECTION_MESSAGE,
        });
        return;
      }

      const idempotencyKey = sanitizeText(req.headers["idempotency-key"] || "", 80);
      if (idempotencyKey && idempotency.has(idempotencyKey)) {
        sendJson(res, 200, { ok: true, id: idempotency.get(idempotencyKey) });
        return;
      }

      if (findByEmail(record.email)) {
        sendJson(res, 409, { ok: false, message: "This email is already registered." });
        return;
      }

      insertRegistration(record);
      if (idempotencyKey) {
        idempotency.set(idempotencyKey, record.id);
        if (idempotency.size > 200) {
          const first = idempotency.keys().next().value;
          idempotency.delete(first);
        }
      }

      sendJson(res, 201, { ok: true, id: record.id });
    } catch (error) {
      sendJson(res, 500, { ok: false, message: "Registration could not be saved." });
    }
    return;
  }

  if (req.method === "GET" && pathname === "/api/health") {
    try {
      db.prepare("SELECT 1 AS ok").get();
      sendJson(res, 200, { ok: true, storage: "sqlite", table: "tournament_registrations" });
    } catch {
      sendJson(res, 500, { ok: false, storage: "sqlite" });
    }
    return;
  }

  if (req.method === "GET" && pathname === "/api/registrations") {
    sendJson(res, 401, { ok: false, message: "Authentication required." });
    return;
  }

  if (req.method === "POST" && pathname === "/api/admin/login") {
    try {
      const ip = clientIp(req);
      if (tooManyLogins(ip)) {
        sendJson(res, 429, { ok: false, message: "Too many login attempts. Try again later." });
        return;
      }

      const payload = JSON.parse((await collectBody(req)) || "{}");
      const password = String(payload.password || "");
      if (!password || !verifyPassword(password, adminAuth.salt, adminAuth.hash)) {
        recordLoginFailure(ip);
        sendJson(res, 401, { ok: false, message: "Invalid password." });
        return;
      }

      loginAttempts.delete(ip);
      const token = createSession();
      sendJson(res, 200, { ok: true }, { "Set-Cookie": sessionCookie(token, SESSION_TTL_MS / 1000) });
    } catch {
      sendJson(res, 400, { ok: false, message: "Invalid login request." });
    }
    return;
  }

  if (req.method === "POST" && pathname === "/api/admin/logout") {
    const token = parseCookies(req)[SESSION_COOKIE];
    if (token) sessions.delete(token);
    sendJson(res, 200, { ok: true }, { "Set-Cookie": sessionCookie("", 0) });
    return;
  }

  if (req.method === "GET" && pathname === "/api/admin/session") {
    sendJson(res, 200, { ok: true, authenticated: Boolean(getSession(req)) });
    return;
  }

  if (req.method === "GET" && pathname === "/api/admin/registrations") {
    if (!requireAdmin(req, res)) return;
    const records = listRegistrations(parseFilters(url));
    sendJson(res, 200, { ok: true, total: records.length, records });
    return;
  }

  if (req.method === "GET" && pathname === "/api/admin/export.csv") {
    if (!requireAdmin(req, res)) return;
    const records = listRegistrations(parseFilters(url));
    send(res, 200, toCsv(records), {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="tournament-registrations.csv"',
      "Cache-Control": "no-store",
    });
    return;
  }

  if (req.method === "GET" && pathname === "/api/admin/export.xls") {
    if (!requireAdmin(req, res)) return;
    const records = listRegistrations(parseFilters(url));
    send(res, 200, toExcel(records), {
      "Content-Type": "application/vnd.ms-excel; charset=utf-8",
      "Content-Disposition": 'attachment; filename="tournament-registrations.xls"',
      "Cache-Control": "no-store",
    });
    return;
  }

  if (pathname.startsWith("/api/")) {
    sendJson(res, 404, { ok: false, message: "Not found." });
    return;
  }

  if (req.method === "GET" || req.method === "HEAD") {
    serveStatic(req, res);
    return;
  }

  send(res, 405, "Method not allowed");
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Winter Edition registration running at http://localhost:${PORT}`);
  console.log(`Organizer admin: http://localhost:${PORT}/admin`);
});
