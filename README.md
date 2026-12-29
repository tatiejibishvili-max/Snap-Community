
# SNAP × WHITE RABBIT — Winter Edition Registration

Multi-step tournament registration for Gudauri on 30 January 2027.

## Technology

- Node.js
- Vercel Serverless Functions
- Supabase
- HTML, CSS and JavaScript

## Run locally

Install dependencies:

```bash
npm install
```

Start the local Vercel development server:

```bash
npm run dev
```

Open the local URL shown in your terminal.

## Environment variables

Create a `.env` file based on `.env.example`.

Required variables:

- `SUPABASE_URL`
- `SUPABASE_SECRET_KEY`
- `ADMIN_PASSWORD`
- `SESSION_SECRET`

Optional variable:

- `ALLOWED_ORIGINS`

Never expose `SUPABASE_SECRET_KEY`, `ADMIN_PASSWORD`, or `SESSION_SECRET` in frontend code or commit them to GitHub.

## Registration storage

Successful registrations are stored in the Supabase table `tournament_registrations`.

Each record includes full name, phone, email, date of birth, citizenship, gender, registration date/time, and status.

The registration database starts empty. Previous participant records are not re-imported.

The Supabase database schema and RPC functions are maintained separately in `supabase/schema.sql`.

The success screen appears only after the database confirms the save. Duplicate email submissions and repeated clicks are rejected.

## Eligibility

- Participants must be at least 17 years old on 30 January 2027.
- Russian citizenship cannot register.
- Rejected attempts are not saved as successful participant records.
- Maximum participant capacity: 64.

## Organizer admin

Open `/admin` on the deployed website.

Admin access requires the `ADMIN_PASSWORD` environment variable.

Admin sessions use signed, secure cookies. `SESSION_SECRET` must contain at least 32 characters.

The admin page can search, filter, and export registrations. Participant records are not publicly readable.

## Deployment to Vercel

1. Push the project to GitHub.
2. Import the GitHub repository into Vercel.
3. Add the required environment variables in Vercel Project Settings.
4. Deploy the project.

For production, use HTTPS and configure `ALLOWED_ORIGINS` with the actual website origin.
