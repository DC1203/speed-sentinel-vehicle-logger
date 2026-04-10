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

For native HTTPS, configure TLS env vars first and then open:
- `https://localhost:3443/index.html`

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

## 7. Supabase setup

Supabase is a very good fit for:
- PostgreSQL database
- photo storage in a Storage bucket

Important architecture note:
- this app is still a Node + Express server
- Supabase does not host this full Express app like Render does
- use Supabase for database + storage, and host `server.js` on a Node host separately if you want production access

Recommended Supabase setup:
1. Create a Supabase project.
2. Copy the Supabase Postgres connection string into `DB_URL`.
3. Set `DB_CLIENT=postgres`.
4. Set `DB_SSL=true`.
5. Create a public Storage bucket, for example `incident-photos`.
6. Add these env vars:
   - `SUPABASE_URL`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SUPABASE_STORAGE_BUCKET`
   - `SUPABASE_STORAGE_FOLDER` (optional, default `cmrg`)
7. Set `JWT_SECRET`, `BOOTSTRAP_ADMIN_USERNAME`, and `BOOTSTRAP_ADMIN_PASSWORD`.
8. Start the app with `npm start`.

## 8. Notes

- Set `DB_CLIENT=postgres` or `DB_CLIENT=mysql`.
- Provide `DB_URL` (recommended) or split DB env vars in `.env.example`.
- Supabase Postgres works with the existing Knex setup because it is standard PostgreSQL.
- Incident photos can now be uploaded to Supabase Storage or Cloudinary, and only URL references are stored in DB.
- If both Supabase Storage and Cloudinary are configured, Supabase Storage is used first.
- API now includes rate limiting and request payload validation.
- Exactly one admin is allowed by backend rules.

## 9. Security hardening summary

The project now includes these hardening measures:

### Authentication and session security

- JWT-based authenticated sessions for protected API routes
- bcrypt password hashing for stored credentials
- login rate limiting to reduce brute-force attempts
- per-session CSRF token issued at login and required on state-changing API requests

Security benefit:
- prevents plain password storage
- reduces credential stuffing and repeated login abuse
- blocks cross-site request forgery on write operations
- ensures protected routes require a valid signed session

### Client-to-server payload protection

- login credentials are encrypted in the browser before submission using RSA-OAEP
- latitude and longitude are encrypted in transit using per-session AES-GCM payload encryption
- dashboards decrypt coordinates locally after fetch and re-encrypt before POST

Security benefit:
- sensitive login fields are not sent as plain JSON values
- coordinate data is not sent as plain text in API payloads
- AES-GCM adds confidentiality and tamper detection for encrypted coordinate fields

Important note:
- this is defense-in-depth, not a replacement for HTTPS/TLS
- the full transport must still be protected with HTTPS to secure tokens, headers, cookies, and all other traffic metadata

### Input validation and injection resistance

- request bodies are validated for expected structure before database writes
- suspicious SQL injection patterns are rejected before route handlers process write requests
- usernames and roles are normalized and strictly validated
- database access uses Knex query building instead of raw SQL string concatenation

Security benefit:
- reduces risk of malformed payload abuse
- lowers SQL injection exposure
- constrains dangerous input before it reaches persistence logic

### Transport security

- native HTTPS server support with `https.createServer(...)`
- optional forced HTTP to HTTPS redirects
- HSTS on secure responses when HTTPS enforcement is enabled
- reverse-proxy aware HTTPS handling through `TRUST_PROXY`

Security benefit:
- encrypts end-to-end traffic in transit when TLS is enabled
- prevents accidental downgrade to plaintext HTTP
- HSTS helps browsers keep using HTTPS after first secure contact

### Browser security headers

- `Content-Security-Policy`
- `Strict-Transport-Security`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `Cross-Origin-Opener-Policy`
- `Cross-Origin-Resource-Policy`

Security benefit:
- reduces clickjacking risk
- reduces MIME sniffing and some injection surfaces
- limits data leakage via referrers
- restricts browser feature exposure
- tightens resource loading and page isolation behavior
- application pages now load JavaScript from external files instead of inline `<script>` blocks, which allows `script-src` to run without `'unsafe-inline'`
- application pages now load CSS from external files and no longer depend on inline `style=""` attributes, which allows `style-src` to run without `'unsafe-inline'`

## 10. HTTPS / TLS hardening

The server now supports:
- native `https.createServer(...)`
- optional HTTP to HTTPS redirects
- HSTS and common secure response headers
- proxy-aware HTTPS enforcement for Nginx/Caddy/Render-style deployments

### Local HTTPS setup

Set these env vars:
- `HTTPS_PORT=3443`
- `HTTP_PORT=3000`
- `FORCE_HTTPS=true`
- `TLS_KEY_PATH=./certs/localhost-key.pem`
- `TLS_CERT_PATH=./certs/localhost-cert.pem`
- `APP_BASE_URL=https://localhost:3443`

Optional:
- `TLS_CA_PATH=...` if your cert chain requires an extra CA bundle
- `TLS_PFX_PATH=...` and `TLS_PFX_PASSPHRASE=...` if you prefer a `.pfx/.p12` bundle instead of separate PEM key/cert files
- `SKIP_DB_INIT=true` if you only want to smoke-test HTTPS startup and redirects without initializing the database

Example local self-signed cert generation with OpenSSL:

```powershell
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes `
  -keyout certs/localhost-key.pem `
  -out certs/localhost-cert.pem `
  -days 365 `
  -subj "/CN=localhost"
```

Then start the app:

```powershell
npm start
```

Access:
- `https://localhost:3443/index.html`

If `FORCE_HTTPS=true`, the app also starts an HTTP redirect listener on `HTTP_PORT` and issues `308` redirects to HTTPS.

### Production reverse proxy setup

Recommended production layout:
- Node app behind Nginx or Caddy
- TLS terminated at the proxy
- proxy forwards traffic to Node over localhost/private network

Set these app env vars behind a proxy:
- `FORCE_HTTPS=true`
- `TRUST_PROXY=true`
- `APP_BASE_URL=https://your-domain.example`

Do not set `TLS_KEY_PATH` / `TLS_CERT_PATH` if TLS is terminated at the proxy.

#### Nginx example

```nginx
server {
    listen 80;
    server_name your-domain.example;
    return 308 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name your-domain.example;

    ssl_certificate /etc/letsencrypt/live/your-domain.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/your-domain.example/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
    }
}
```

#### Caddy example

```caddy
your-domain.example {
    reverse_proxy 127.0.0.1:3000 {
        header_up X-Forwarded-Proto https
        header_up X-Forwarded-Host {host}
    }
}
```

### Important deployment notes

- HSTS is only sent on secure requests when `FORCE_HTTPS=true`.
- `TRUST_PROXY=true` is required when HTTPS is terminated upstream; otherwise Express may not treat requests as secure.
- Native HTTPS mode requires readable cert and key files on disk.
- Native HTTPS mode also supports a readable PFX bundle via `TLS_PFX_PATH`.
- `SKIP_DB_INIT=true` is only for infrastructure smoke tests; it is not a normal application runtime mode.
- Self-signed local certificates protect encryption in transit but will still show browser trust warnings unless you trust the cert locally.

## 11. Deployment checklist

Before pushing this repo:
- do not commit `.env`
- rotate any secret that has been shared or exposed during development
- confirm `.gitignore` excludes `.env`, `certs/`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, and `*.log`
- keep only `.env.example` in Git
- make sure your real `JWT_SECRET` is strong and random in the deployment environment
- make sure your production `DB_URL` is the full provider connection string

Quick pre-push check:

```powershell
git status --short
git check-ignore .env
git check-ignore certs\localhost-cert.pem
```

## 12. GitHub push commands

Initialize and push if this repo is not already connected:

```powershell
git init
git add .
git commit -m "Harden app security and deployment setup"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO.git
git push -u origin main
```

If the repo already has a remote:

```powershell
git add .
git commit -m "Harden app security and deployment setup"
git push
```

Useful safety checks before push:

```powershell
git remote -v
git status
git diff -- .env
```

`git diff -- .env` should show nothing tracked. If `.env` is already tracked in Git history, remove it from tracking before push:

```powershell
git rm --cached .env
git commit -m "Stop tracking local environment file"
git push
```

## 13. Supabase deployment notes

Use these env vars when connecting this app to Supabase:
- `NODE_ENV=production`
- `JWT_SECRET=<strong-random-secret>`
- `DB_CLIENT=postgres`
- `DB_URL=<full-supabase-postgres-url>`
- `DB_SSL=true`
- `SUPABASE_URL=https://YOUR-PROJECT.supabase.co`
- `SUPABASE_SERVICE_ROLE_KEY=<service-role-key>`
- `SUPABASE_STORAGE_BUCKET=incident-photos`
- `SUPABASE_STORAGE_FOLDER=cmrg`
- `BOOTSTRAP_ADMIN_USERNAME=<value>`
- `BOOTSTRAP_ADMIN_PASSWORD=<value>`

If your Node host terminates TLS at a reverse proxy or platform edge, also set:
- `FORCE_HTTPS=true`
- `TRUST_PROXY=true`
- `APP_BASE_URL=https://YOUR-APP-DOMAIN`

Important free-tier note:
- Supabase free tier can cover your database and photo storage
- this repository still needs a Node runtime somewhere for `server.js`
- if you want the entire app to live only inside Supabase, the backend must be rewritten into Supabase Edge Functions or direct client-side Supabase access

After deployment, verify:
- `/api/health`
- admin login works
- `/api/db` loads data after login
- incident submission stores rows in Supabase Postgres
- incident photo upload stores files in the Supabase bucket
