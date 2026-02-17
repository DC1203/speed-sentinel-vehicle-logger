# CMRG Full Stack Setup (Today Plan)

This project now runs as:
- Frontend: `index.html`, `user-dashboard.html`, `admin-dashboard.html`
- Backend: `server.js` (Node + Express)
- Database: `cmrg.sqlite` (SQLite with multiple tables)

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

## 3. Default login from DB

- User: `user001` / `User@123`
- Admin: `admin001` / `Admin@123`

These are now validated by backend API (`/api/auth/login`) and not hardcoded checks.

## 4. Database tables created

Backend creates these tables automatically in `cmrg.sqlite`:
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
- `POST /api/db` (admin only)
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

- SQLite file is local to the server container. For long-term production durability, move to PostgreSQL/MySQL next.
- Incident photos are uploaded to Cloudinary and only URL references are stored in DB.
- API now includes rate limiting and request payload validation.
