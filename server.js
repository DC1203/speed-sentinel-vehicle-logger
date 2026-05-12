require("dotenv").config();
const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const https = require("https");
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const knexLib = require("knex");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || "vsms-dev-secret";
const DB_JSON_LIMIT = process.env.DB_JSON_LIMIT || "1mb";
const RUNNING_ON_RENDER = String(process.env.RENDER || "false").toLowerCase() === "true";
const RUNNING_ON_KOYEB = Boolean(String(process.env.KOYEB_PUBLIC_DOMAIN || "").trim());

const DB_CLIENT = String(process.env.DB_CLIENT || "postgres").toLowerCase().trim();
const DB_URL = String(process.env.DB_URL || "").trim();
const DB_HOST = String(process.env.DB_HOST || "").trim();
const DB_PORT = Number(process.env.DB_PORT || (DB_CLIENT === "mysql" ? 3306 : 5432));
const DB_NAME = String(process.env.DB_NAME || "").trim();
const DB_USER = String(process.env.DB_USER || "").trim();
const DB_PASSWORD = String(process.env.DB_PASSWORD || "").trim();
const DB_SSL = String(process.env.DB_SSL || "false").toLowerCase() === "true";
const APP_BASE_URL = String(
  process.env.APP_BASE_URL
  || process.env.RENDER_EXTERNAL_URL
  || (RUNNING_ON_KOYEB ? `https://${process.env.KOYEB_PUBLIC_DOMAIN}` : "")
).trim();
const FORCE_HTTPS = String(process.env.FORCE_HTTPS || "false").toLowerCase() === "true";
const HTTPS_PORT = Number(process.env.HTTPS_PORT || PORT);
const HTTP_PORT = Number(process.env.HTTP_PORT || 8080);
const TLS_KEY_PATH = String(process.env.TLS_KEY_PATH || "").trim();
const TLS_CERT_PATH = String(process.env.TLS_CERT_PATH || "").trim();
const TLS_CA_PATH = String(process.env.TLS_CA_PATH || "").trim();
const TLS_PFX_PATH = String(process.env.TLS_PFX_PATH || "").trim();
const TLS_PFX_PASSPHRASE = String(process.env.TLS_PFX_PASSPHRASE || "");
const TRUST_PROXY = String(
  process.env.TRUST_PROXY
  || ((RUNNING_ON_RENDER || RUNNING_ON_KOYEB) ? "true" : "false")
).toLowerCase() === "true";
const SKIP_DB_INIT = String(process.env.SKIP_DB_INIT || "false").toLowerCase() === "true";
const BOOTSTRAP_ADMIN_USERNAME = String(process.env.BOOTSTRAP_ADMIN_USERNAME || "").trim();
const BOOTSTRAP_ADMIN_PASSWORD = String(process.env.BOOTSTRAP_ADMIN_PASSWORD || "").trim();

const LOGIN_KEY_PAIR = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

function canRunNativeHttps() {
  return Boolean((TLS_KEY_PATH && TLS_CERT_PATH) || TLS_PFX_PATH);
}

function loadTlsOptions() {
  if (!canRunNativeHttps()) return null;
  const options = TLS_PFX_PATH
    ? { pfx: fs.readFileSync(TLS_PFX_PATH), passphrase: TLS_PFX_PASSPHRASE || undefined }
    : { key: fs.readFileSync(TLS_KEY_PATH), cert: fs.readFileSync(TLS_CERT_PATH) };
  if (TLS_CA_PATH) options.ca = fs.readFileSync(TLS_CA_PATH);
  return options;
}

function targetHttpsOrigin(req) {
  if (APP_BASE_URL) return APP_BASE_URL.replace(/\/+$/, "");
  const host = req.headers.host || `localhost:${HTTPS_PORT}`;
  const normalizedHost = canRunNativeHttps() ? host.replace(/:\d+$/, `:${HTTPS_PORT}`) : host;
  return `https://${normalizedHost}`;
}

function knexClient() {
  if (["postgres", "postgresql"].includes(DB_CLIENT)) return "pg";
  if (DB_CLIENT === "mysql") return "mysql2";
  throw new Error("DB_CLIENT must be 'postgres' or 'mysql'.");
}

function knexConnection() {
  if (DB_URL) {
    if (!DB_SSL) return DB_URL;
    if (DB_CLIENT === "mysql") return { uri: DB_URL, ssl: { rejectUnauthorized: false } };
    return { connectionString: DB_URL, ssl: { rejectUnauthorized: false } };
  }
  if (!DB_HOST || !DB_NAME || !DB_USER) {
    throw new Error("Set DB_URL or DB_HOST/DB_PORT/DB_NAME/DB_USER/DB_PASSWORD.");
  }
  const base = { host: DB_HOST, port: DB_PORT, database: DB_NAME, user: DB_USER, password: DB_PASSWORD };
  if (DB_CLIENT === "mysql") return DB_SSL ? { ...base, ssl: { rejectUnauthorized: false } } : base;
  return { ...base, ssl: DB_SSL ? { rejectUnauthorized: false } : false };
}

const db = knexLib({ client: knexClient(), connection: knexConnection(), pool: { min: 0, max: 10 } });

if (TRUST_PROXY) app.set("trust proxy", 1);

app.disable("x-powered-by");
app.use(express.json({ limit: DB_JSON_LIMIT }));

app.use((req, res, next) => {
  const isSecure = req.secure || req.headers["x-forwarded-proto"] === "https";
  if (FORCE_HTTPS && !isSecure && (canRunNativeHttps() || TRUST_PROXY)) {
    return res.redirect(308, `${targetHttpsOrigin(req)}${req.originalUrl}`);
  }
  next();
});

app.use((req, res, next) => {
  const isSecure = req.secure || req.headers["x-forwarded-proto"] === "https";
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(self)");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests");
  if (FORCE_HTTPS && isSecure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  next();
});

app.use(express.static(__dirname));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again later." }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many login attempts. Please try again later." }
});

const cleanText = (v, n = 200) => String(v ?? "").trim().slice(0, n);
const cleanRole = (v) => (["admin", "editor", "user"].includes(cleanText(v, 20).toLowerCase()) ? cleanText(v, 20).toLowerCase() : "");
const cleanUsername = (v) => (/^[A-Za-z0-9_.-]{3,60}$/.test(cleanText(v, 60)) ? cleanText(v, 60) : "");
const SQLI_PATTERN = /(?:--|\/\*|\*\/|;|\b(?:union|select|insert|update|delete|drop|alter|truncate|exec(?:ute)?|sleep|benchmark)\b|\b(?:or|and)\b\s+['"(0-9])/i;

function randomB64(size = 32) {
  return crypto.randomBytes(size).toString("base64");
}

function b64ToBuf(value) {
  return Buffer.from(String(value || ""), "base64");
}

function decryptClientSecret(payload) {
  if (!payload || typeof payload !== "object" || payload.alg !== "rsa-oaep-sha256" || !payload.data) {
    throw new Error("Encrypted credential payload is required.");
  }
  const decrypted = crypto.privateDecrypt(
    { key: LOGIN_KEY_PAIR.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    b64ToBuf(payload.data)
  );
  return decrypted.toString("utf8");
}

function rejectSqlInjection(req, res, next) {
  const scan = (value) => {
    if (value === null || value === undefined) return false;
    if (typeof value === "string") return SQLI_PATTERN.test(value);
    if (Array.isArray(value)) return value.some(scan);
    if (typeof value === "object") return Object.values(value).some(scan);
    return false;
  };
  if (scan(req.body) || scan(req.params) || scan(req.query)) {
    return res.status(400).json({ error: "Rejected suspicious input." });
  }
  next();
}

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Authentication required" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired session" });
  }
}

function requireCsrf(req, res, next) {
  if (!req.user?.csrfToken || req.headers["x-csrf-token"] !== req.user.csrfToken) {
    return res.status(403).json({ error: "Invalid CSRF token" });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") return res.status(403).json({ error: "Admin access required" });
  next();
}

function countRow(row) {
  return Number(row?.c || row?.count || 0);
}

async function ensureSchema() {
  if (!(await db.schema.hasTable("users"))) {
    await db.schema.createTable("users", (t) => {
      t.increments("id").primary();
      t.string("username", 60).notNullable().unique();
      t.string("password_hash", 200).notNullable();
      t.string("role", 20).notNullable().defaultTo("user");
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }

  if (!(await db.schema.hasTable("speed_logs"))) {
    await db.schema.createTable("speed_logs", (t) => {
      t.bigIncrements("id").primary();
      t.string("user_name", 60).notNullable();
      t.string("date", 20);
      t.string("start_at", 40).notNullable();
      t.string("stop_at", 40).notNullable();
      t.decimal("average_speed_kmh", 10, 2).notNullable().defaultTo(0);
      t.integer("above_60_count").notNullable().defaultTo(0);
      t.integer("sample_count").notNullable().defaultTo(0);
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }
}

async function countAdmins() {
  return countRow(await db("users").where({ role: "admin" }).count({ c: "*" }).first());
}

async function ensureBootstrapAdmin() {
  if (await countAdmins()) return;
  if (!BOOTSTRAP_ADMIN_USERNAME || !BOOTSTRAP_ADMIN_PASSWORD) {
    console.warn("No admin user exists. Set BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD, then restart.");
    return;
  }
  const username = cleanUsername(BOOTSTRAP_ADMIN_USERNAME);
  if (!username) throw new Error("BOOTSTRAP_ADMIN_USERNAME must be 3-60 chars using letters, numbers, underscore, dot or hyphen.");
  await db("users").insert({ username, password_hash: bcrypt.hashSync(BOOTSTRAP_ADMIN_PASSWORD, 12), role: "admin" });
  console.log(`Bootstrap admin created: ${username}`);
}

function validateSpeedLogPayload(input, authUser) {
  if (!input || typeof input !== "object") return { ok: false, error: "Invalid speed log payload." };
  const userId = cleanText(authUser, 60);
  const startAt = cleanText(input.startAt, 40);
  const stopAt = cleanText(input.stopAt, 40);
  if (!userId || !startAt || !stopAt) return { ok: false, error: "startAt and stopAt are required." };
  const averageSpeedKmh = Math.max(0, Number(input.averageSpeedKmh || 0));
  const above60Count = Math.max(0, Math.floor(Number(input.above60Count || 0)));
  const sampleCount = Math.max(0, Math.floor(Number(input.sampleCount || 0)));
  const date = cleanText(input.date, 20) || cleanText(startAt, 20);
  return {
    ok: true,
    speedLog: {
      userId,
      date,
      startAt,
      stopAt,
      averageSpeedKmh: Number.isFinite(averageSpeedKmh) ? Number(averageSpeedKmh.toFixed(2)) : 0,
      above60Count: Number.isFinite(above60Count) ? above60Count : 0,
      sampleCount: Number.isFinite(sampleCount) ? sampleCount : 0
    }
  };
}

async function getSpeedLogs() {
  const rows = await db("speed_logs").select("*").orderBy("id", "desc");
  return rows.map((r) => ({
    id: Number(r.id),
    userId: r.user_name,
    date: r.date || "",
    startAt: r.start_at,
    stopAt: r.stop_at,
    averageSpeedKmh: r.average_speed_kmh === null ? 0 : Number(r.average_speed_kmh),
    above60Count: Number(r.above_60_count || 0),
    sampleCount: Number(r.sample_count || 0)
  }));
}

async function insertSpeedLog(speedLog) {
  const row = {
    user_name: speedLog.userId,
    date: speedLog.date || null,
    start_at: speedLog.startAt,
    stop_at: speedLog.stopAt,
    average_speed_kmh: speedLog.averageSpeedKmh,
    above_60_count: speedLog.above60Count,
    sample_count: speedLog.sampleCount
  };
  if (DB_CLIENT === "mysql") {
    const result = await db("speed_logs").insert(row);
    return Array.isArray(result) ? result[0] : null;
  }
  const inserted = await db("speed_logs").insert(row).returning("id");
  return Array.isArray(inserted) ? inserted[0]?.id ?? inserted[0] : null;
}

app.post("/api/auth/login", loginLimiter, async (req, res) => {
  try {
    const username = cleanUsername(decryptClientSecret(req.body?.username));
    const password = cleanText(decryptClientSecret(req.body?.password), 200);
    const requestedRole = cleanRole(decryptClientSecret(req.body?.role));
    if (!username || !password) return res.status(400).json({ error: "Username and password are required" });

    const row = await db("users").select("username", "password_hash", "role").where({ username }).first();
    if (!row || !bcrypt.compareSync(password, row.password_hash)) return res.status(401).json({ error: "Invalid credentials" });

    const role = String(row.role).toLowerCase();
    if (requestedRole === "admin") {
      if (!["admin", "editor"].includes(role)) return res.status(403).json({ error: "Role mismatch" });
    } else if (requestedRole && role !== requestedRole) {
      return res.status(403).json({ error: "Role mismatch" });
    }

    const csrfToken = randomB64(24);
    const token = jwt.sign({ username: row.username, role, csrfToken }, JWT_SECRET, { expiresIn: "12h" });
    res.json({ token, username: row.username, role, csrfToken });
  } catch {
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/security/public-key", (_req, res) => {
  res.json({ algorithm: "rsa-oaep-sha256", publicKey: LOGIN_KEY_PAIR.publicKey });
});

app.get("/api/db", requireAuth, async (_req, res) => {
  try {
    res.json({ speedLogs: await getSpeedLogs() });
  } catch {
    res.status(500).json({ error: "Could not load speed logs" });
  }
});

app.get("/api/users", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const users = await db("users")
      .select("username", "role", "created_at")
      .orderByRaw("CASE role WHEN 'admin' THEN 0 WHEN 'editor' THEN 1 ELSE 2 END")
      .orderBy("username", "asc");
    res.json({ users });
  } catch {
    res.status(500).json({ error: "Could not load users" });
  }
});

app.post("/api/users", requireAuth, requireCsrf, rejectSqlInjection, requireAdmin, async (req, res) => {
  try {
    const username = cleanUsername(req.body?.username);
    const password = cleanText(req.body?.password, 200);
    const role = cleanRole(req.body?.role);
    if (!username || !password || !role) return res.status(400).json({ error: "username, password and role are required." });
    if (role === "admin" && await countAdmins()) return res.status(400).json({ error: "Only one admin is allowed." });
    if (await db("users").select("username").where({ username }).first()) return res.status(409).json({ error: "Username already exists." });
    await db("users").insert({ username, password_hash: bcrypt.hashSync(password, 12), role });
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Could not create user" });
  }
});

app.patch("/api/users/:username", requireAuth, requireCsrf, rejectSqlInjection, requireAdmin, async (req, res) => {
  try {
    const target = cleanUsername(req.params.username);
    if (!target) return res.status(400).json({ error: "Invalid username." });
    const row = await db("users").select("role").where({ username: target }).first();
    if (!row) return res.status(404).json({ error: "User not found." });

    const patch = {};
    if (req.body?.password !== undefined) {
      const password = cleanText(req.body?.password, 200);
      if (!password) return res.status(400).json({ error: "Password cannot be empty." });
      patch.password_hash = bcrypt.hashSync(password, 12);
    }
    if (req.body?.role !== undefined) {
      const nextRole = cleanRole(req.body?.role);
      if (!nextRole) return res.status(400).json({ error: "Invalid role." });
      const currentRole = String(row.role).toLowerCase();
      if (currentRole === "admin" && nextRole !== "admin") return res.status(400).json({ error: "Admin role cannot be changed." });
      if (currentRole !== "admin" && nextRole === "admin" && await countAdmins()) return res.status(400).json({ error: "Only one admin is allowed." });
      patch.role = nextRole;
    }
    if (!Object.keys(patch).length) return res.status(400).json({ error: "No updates provided." });

    await db("users").where({ username: target }).update(patch);
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Could not update user" });
  }
});

app.delete("/api/users/:username", requireAuth, requireCsrf, rejectSqlInjection, requireAdmin, async (req, res) => {
  try {
    const target = cleanUsername(req.params.username);
    if (!target) return res.status(400).json({ error: "Invalid username." });
    const row = await db("users").select("role").where({ username: target }).first();
    if (!row) return res.status(404).json({ error: "User not found." });
    if (String(row.role).toLowerCase() === "admin") return res.status(400).json({ error: "Admin account cannot be deleted." });
    await db("users").where({ username: target }).del();
    res.json({ ok: true });
  } catch {
    res.status(500).json({ error: "Could not delete user" });
  }
});

app.post("/api/speed-logs", requireAuth, requireCsrf, rejectSqlInjection, async (req, res) => {
  const check = validateSpeedLogPayload(req.body, req.user.username);
  if (!check.ok) return res.status(400).json({ error: check.error });
  try {
    const id = await insertSpeedLog(check.speedLog);
    res.json({ ok: true, id });
  } catch {
    res.status(500).json({ error: "Could not save speed log" });
  }
});

app.delete("/api/speed-logs", requireAuth, requireCsrf, rejectSqlInjection, requireAdmin, async (req, res) => {
  try {
    const ids = Array.isArray(req.body?.ids)
      ? req.body.ids.map((id) => Number(id)).filter((id) => Number.isInteger(id) && id > 0)
      : [];
    const deleted = ids.length ? await db("speed_logs").whereIn("id", ids).del() : await db("speed_logs").del();
    res.json({ ok: true, deleted: Number(deleted || 0) });
  } catch {
    res.status(500).json({ error: "Could not delete speed logs" });
  }
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, now: new Date().toISOString() });
});

(async () => {
  try {
    if (!SKIP_DB_INIT) {
      await ensureSchema();
      await ensureBootstrapAdmin();
    }

    if (JWT_SECRET === "vsms-dev-secret") {
      console.warn("Warning: JWT_SECRET is using default dev value. Set a strong JWT_SECRET in production.");
    }

    if (canRunNativeHttps()) {
      https.createServer(loadTlsOptions(), app).listen(HTTPS_PORT, () => {
        console.log(`SpeedSentinel Vehicle Logger HTTPS server running on https://localhost:${HTTPS_PORT}`);
      });
      if (FORCE_HTTPS) {
        http.createServer((req, res) => {
          const host = req.headers.host || `localhost:${HTTP_PORT}`;
          const targetHost = APP_BASE_URL ? APP_BASE_URL.replace(/^https?:\/\//, "").replace(/\/+$/, "") : host.replace(/:\d+$/, `:${HTTPS_PORT}`);
          res.writeHead(308, { Location: `https://${targetHost}${req.url}` });
          res.end();
        }).listen(HTTP_PORT);
      }
    } else {
      app.listen(PORT, () => {
        console.log(`SpeedSentinel Vehicle Logger server running on http://localhost:${PORT}`);
      });
    }
  } catch (err) {
    console.error("Startup failed:", err.message);
    process.exit(1);
  }
})();
