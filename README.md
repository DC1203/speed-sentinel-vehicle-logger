# CMRG Full Stack Setup (Today Plan)

This project now runs as:
- Frontend: `index.html`, `user-dashboard.html`, `admin-dashboard.html`
- Backend: `server.js` (Node + Express)
- Database: `PostgreSQL` or `MySQL` (via Knex)

## 1. Install dependencies

```powershell
npm install
```

## 2. Start the app

```powershell
npm start
```

Open:
- `http://localhost:3000/index.html`

## 3. User login setup (no default credentials)

- No default `user001/admin001` accounts are auto-created now.
- Create your first admin by setting these env vars before startup:
  - `BOOTSTRAP_ADMIN_USERNAME`
  - `BOOTSTRAP_ADMIN_PASSWORD`
- On server start, bootstrap admin is created only if no admin exists.
- After first admin login, use Admin Dashboard -> `User Management` to create:
  - multiple `user` accounts
  - optional `editor` accounts (edit DB access)

Passwords are always stored as bcrypt hashes (`password_hash`) and never stored as plain text.

## 4. Database tables created

Backend creates these tables automatically in your configured SQL DB:
- `users`
- `routes`
- `services`
- `faults`
- `fault_spares`
- `incidents`
- `incident_faults`
- `incident_photos`

## 5. Data flow

- `index.html` logs in via API and stores session token.
- `user-dashboard.html` reads DB from server and submits incidents to server.
- `admin-dashboard.html` reads DB from server and saves admin changes back to DB.

## 6. Important API endpoints

- `POST /api/auth/login`
- `GET /api/db`
- `POST /api/db` (admin/editor)
- `GET /api/users` (admin only)
- `POST /api/users` (admin only)
- `PATCH /api/users/:username` (admin only)
- `DELETE /api/users/:username` (admin only)
- `POST /api/incidents`
- `GET /api/health`

## 7. Host today (quickest)

1. Push this folder to GitHub.
2. Create a Render Web Service (or Railway service).
3. Build command: `npm install`
4. Start command: `npm start`
5. Set env var `JWT_SECRET` to a strong random value.
6. Add Cloudinary env vars for photo storage:
   - `CLOUDINARY_CLOUD_NAME`
   - `CLOUDINARY_API_KEY`
   - `CLOUDINARY_API_SECRET`
   - `CLOUDINARY_FOLDER` (optional, default `cmrg`)
7. Deploy and open `/index.html`.

## 8. Notes

- Set `DB_CLIENT=postgres` or `DB_CLIENT=mysql`.
- Provide `DB_URL` (recommended) or split DB env vars in `.env.example`.
- Incident photos are uploaded to Cloudinary and only URL references are stored in DB.
- API now includes rate limiting and request payload validation.
- Exactly one admin is allowed by backend rules.
