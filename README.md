# SNAP × WHITE RABBIT — Winter Edition Registration

Multi-step tournament registration for Gudauri on 30 January 2027.

## Run locally

```bash
npm start
```

Open [http://localhost:5188](http://localhost:5188).

## Registration storage

Successful registrations are stored in the SQLite database `data/tournament.sqlite`, table `tournament_registrations`.

Each record includes full name, phone, email, date of birth, citizenship, gender, registration date/time, and status.

Existing records from `data/registrations.json` are migrated automatically the first time the new server starts.

The success screen appears only after the database confirms the save. Duplicate email submissions and repeated clicks are rejected.

## Eligibility

- Participants must be at least 17 years old on 30 January 2027.
- Russian citizenship cannot register.
- Rejected attempts are not saved as successful participant records.

## Organizer admin

Open [http://localhost:5188/admin](http://localhost:5188/admin).

On first start, the server creates a password in `data/admin-password.txt`. You can also set `ADMIN_PASSWORD` in the environment.

The admin page can search, filter, and export registrations. Participant records are not publicly readable.
