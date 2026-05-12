# SpeedSentinel Vehicle Logger

This app now focuses only on vehicle speed detection and speed session logging.

## What remains

- User login and admin login
- Vehicle speed detection from device geolocation
- Start/stop speed monitoring sessions
- Per-user speed log history
- Admin view of all speed logs
- Admin user management

## Run locally

```powershell
npm install
npm start
```

Open:

- `http://localhost:3000/index.html`

## First admin setup

No default users are created automatically. Before first startup, set:

```powershell
$env:BOOTSTRAP_ADMIN_USERNAME="admin001"
$env:BOOTSTRAP_ADMIN_PASSWORD="change-this-password"
```

After the first admin exists, use the Admin Dashboard to create user accounts.

## Database

The backend uses Knex with PostgreSQL or MySQL. Configure either `DB_URL` or the split `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, and `DB_PASSWORD` values.

Tables created by the current app:

- `users`
- `speed_logs`

Older deployments may still contain previous tables, but the current software no longer uses them.

## API

- `POST /api/auth/login`
- `GET /api/security/public-key`
- `GET /api/db`
- `GET /api/users` admin only
- `POST /api/users` admin only
- `PATCH /api/users/:username` admin only
- `DELETE /api/users/:username` admin only
- `POST /api/speed-logs`
- `DELETE /api/speed-logs` admin only
- `GET /api/health`

## Notes

Speed detection requires a browser/device that allows geolocation. The app uses GPS speed when available and falls back to distance-over-time between location updates.
