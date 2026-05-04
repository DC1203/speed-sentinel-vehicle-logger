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
const JWT_SECRET = process.env.JWT_SECRET || "cmrg-dev-secret";
const DB_JSON_LIMIT = process.env.DB_JSON_LIMIT || "25mb";
const COORD_ENCRYPTION_ALGO = "aes-256-gcm";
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

const cleanEnv = (v) => String(v || "").trim().replace(/^["']|["']$/g, "");
const CLOUDINARY_CLOUD_NAME = cleanEnv(process.env.CLOUDINARY_CLOUD_NAME);
const CLOUDINARY_API_KEY = cleanEnv(process.env.CLOUDINARY_API_KEY);
const CLOUDINARY_API_SECRET = cleanEnv(process.env.CLOUDINARY_API_SECRET);
const CLOUDINARY_FOLDER = cleanEnv(process.env.CLOUDINARY_FOLDER || "cmrg");
const SUPABASE_URL = cleanEnv(process.env.SUPABASE_URL);
const SUPABASE_SERVICE_ROLE_KEY = cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
const SUPABASE_STORAGE_BUCKET = cleanEnv(process.env.SUPABASE_STORAGE_BUCKET || "incident-photos");
const SUPABASE_STORAGE_FOLDER = cleanEnv(process.env.SUPABASE_STORAGE_FOLDER || "cmrg");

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
    : {
      key: fs.readFileSync(TLS_KEY_PATH),
      cert: fs.readFileSync(TLS_CERT_PATH)
    };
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
    if (DB_CLIENT === "mysql") {
      return { uri: DB_URL, ssl: { rejectUnauthorized: false } };
    }
    return { connectionString: DB_URL, ssl: { rejectUnauthorized: false } };
  }
  if (!DB_HOST || !DB_NAME || !DB_USER) {
    throw new Error("Set DB_URL or DB_HOST/DB_PORT/DB_NAME/DB_USER/DB_PASSWORD.");
  }
  const base = { host: DB_HOST, port: DB_PORT, database: DB_NAME, user: DB_USER, password: DB_PASSWORD };
  if (DB_CLIENT === "mysql") {
    return DB_SSL ? { ...base, ssl: { rejectUnauthorized: false } } : base;
  }
  return { ...base, ssl: DB_SSL ? { rejectUnauthorized: false } : false };
}

const db = knexLib({ client: knexClient(), connection: knexConnection(), pool: { min: 0, max: 10 } });

if (TRUST_PROXY) {
  app.set("trust proxy", 1);
}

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
  res.setHeader("Permissions-Policy", "camera=(self), microphone=(), geolocation=(self)");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  const connectSources = ["'self'", "https://api.cloudinary.com"];
  if (SUPABASE_URL) connectSources.push(SUPABASE_URL);
  res.setHeader("Content-Security-Policy", `default-src 'self'; script-src 'self' https://unpkg.com https://cdnjs.cloudflare.com; style-src 'self' https://unpkg.com; img-src 'self' data: blob: https:; connect-src ${connectSources.join(" ")}; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests`);
  if (FORCE_HTTPS && isSecure) {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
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

const toArray = (v, f = []) => (Array.isArray(v) ? v : f);
const cleanText = (v, n = 200) => String(v ?? "").trim().slice(0, n);
const asNum = (v) => (v === null || v === undefined || v === "" ? null : (Number.isFinite(Number(v)) ? Number(v) : null));
const cleanRole = (v) => (["admin", "editor", "user"].includes(cleanText(v, 20).toLowerCase()) ? cleanText(v, 20).toLowerCase() : "");
const cleanUsername = (v) => (/^[A-Za-z0-9_.-]{3,60}$/.test(cleanText(v, 60)) ? cleanText(v, 60) : "");
const SQLI_PATTERN = /(?:--|\/\*|\*\/|;|\b(?:union|select|insert|update|delete|drop|alter|truncate|exec(?:ute)?|sleep|benchmark)\b|\b(?:or|and)\b\s+['"(0-9])/i;

function parseJson(v, fallback) {
  if (!v) return fallback;
  try { return JSON.parse(v); } catch { return fallback; }
}

function uniqueStrings(arr, max = 30, maxLen = 200) {
  return [...new Set(toArray(arr, []).map((x) => cleanText(x, maxLen)).filter(Boolean).slice(0, max))];
}

function randomB64(size = 32) {
  return crypto.randomBytes(size).toString("base64");
}

function b64ToBuf(value) {
  return Buffer.from(String(value || ""), "base64");
}

function encryptTextForSession(plainText, base64Key) {
  const key = b64ToBuf(base64Key);
  if (key.length !== 32) throw new Error("Invalid session encryption key.");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(COORD_ENCRYPTION_ALGO, key, iv);
  const data = Buffer.concat([cipher.update(String(plainText), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: COORD_ENCRYPTION_ALGO,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    data: data.toString("base64")
  };
}

function decryptTextForSession(payload, base64Key) {
  if (!payload || typeof payload !== "object") throw new Error("Encrypted payload is required.");
  if (payload.alg !== COORD_ENCRYPTION_ALGO) throw new Error("Unsupported encryption payload.");
  const key = b64ToBuf(base64Key);
  if (key.length !== 32) throw new Error("Invalid session encryption key.");
  const decipher = crypto.createDecipheriv(COORD_ENCRYPTION_ALGO, key, b64ToBuf(payload.iv));
  decipher.setAuthTag(b64ToBuf(payload.tag));
  const plain = Buffer.concat([decipher.update(b64ToBuf(payload.data)), decipher.final()]);
  return plain.toString("utf8");
}

function decryptClientSecret(payload) {
  if (!payload || typeof payload !== "object" || payload.alg !== "rsa-oaep-sha256" || !payload.data) {
    throw new Error("Encrypted credential payload is required.");
  }
  const decrypted = crypto.privateDecrypt(
    {
      key: LOGIN_KEY_PAIR.privateKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256"
    },
    b64ToBuf(payload.data)
  );
  return decrypted.toString("utf8");
}

function looksLikeEncrypted(payload) {
  return Boolean(payload && typeof payload === "object" && payload.alg === COORD_ENCRYPTION_ALGO && payload.iv && payload.tag && payload.data);
}

function rejectSqlInjection(req, res, next) {
  const visited = new WeakSet();
  const scan = (value, path = "body") => {
    if (value === null || value === undefined) return null;
    if (typeof value === "string") {
      if (value.startsWith("data:image/")) return null;
      return SQLI_PATTERN.test(value) ? path : null;
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        const hit = scan(value[i], `${path}[${i}]`);
        if (hit) return hit;
      }
      return null;
    }
    if (typeof value === "object") {
      if (visited.has(value)) return null;
      visited.add(value);
      for (const [key, nested] of Object.entries(value)) {
        const hit = scan(nested, `${path}.${key}`);
        if (hit) return hit;
      }
    }
    return null;
  };

  const hit = scan(req.body) || scan(req.params, "params") || scan(req.query, "query");
  if (hit) return res.status(400).json({ error: `Rejected suspicious input at ${hit}.` });
  next();
}

function countRow(row) {
  const raw = row?.c ?? row?.count ?? row?.["count(*)"] ?? row?.["COUNT(*)"];
  return Number(raw || 0);
}

async function insertFaultAndGetId(trx, row) {
  if (DB_CLIENT === "postgres" || DB_CLIENT === "postgresql") {
    const inserted = await trx("faults").insert(row).returning("id");
    return Number(inserted?.[0]?.id ?? inserted?.[0]);
  }
  const inserted = await trx("faults").insert(row);
  return Number(Array.isArray(inserted) ? inserted[0] : inserted);
}

async function upsertFaultCatalogEntry(name, info) {
  const faultName = cleanText(name, 150);
  const remedy = cleanText(info?.remedy, 2000);
  const spares = uniqueStrings(info?.spares, 120, 200);
  if (!faultName || !remedy) {
    throw new Error("Fault name and remedy are required.");
  }

  await db.transaction(async (trx) => {
    const existingRows = await trx("faults").select("id").where({ name: faultName }).orderBy("id", "asc");
    let faultId;

    if (existingRows.length) {
      faultId = Number(existingRows[0].id);
      await trx("faults").where({ id: faultId }).update({ remedy });
      await trx("fault_spares").where({ fault_id: faultId }).del();

      const duplicateIds = existingRows.slice(1).map((row) => Number(row.id)).filter(Number.isFinite);
      if (duplicateIds.length) {
        await trx("faults").whereIn("id", duplicateIds).del();
      }
    } else {
      faultId = await insertFaultAndGetId(trx, { name: faultName, remedy });
    }

    for (const spare of spares) {
      await trx("fault_spares").insert({ fault_id: faultId, spare_name: spare });
    }
  });

  return { name: faultName, remedy, spares };
}

async function deleteFaultCatalogEntry(name) {
  const faultName = cleanText(name, 150);
  if (!faultName) {
    throw new Error("Fault name is required.");
  }
  return db("faults").where({ name: faultName }).del();
}

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Missing token" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    if (!req.user?.csrfToken || !req.user?.dataKey) return res.status(401).json({ error: "Invalid session token" });
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
}

function requireCsrf(req, res, next) {
  const csrfHeader = cleanText(req.headers["x-csrf-token"], 200);
  if (!csrfHeader || csrfHeader !== req.user?.csrfToken) {
    return res.status(403).json({ error: "CSRF validation failed" });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") return res.status(403).json({ error: "Admin access required" });
  next();
}

function requireEditorOrAdmin(req, res, next) {
  if (!req.user || !["admin", "editor"].includes(req.user.role)) return res.status(403).json({ error: "Edit access required" });
  next();
}
async function createTables() {
  if (!(await db.schema.hasTable("users"))) {
    await db.schema.createTable("users", (t) => {
      t.increments("id").primary();
      t.string("username", 60).notNullable().unique();
      t.string("password_hash", 200).notNullable();
      t.string("role", 20).notNullable();
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }
  if (!(await db.schema.hasTable("routes"))) {
    await db.schema.createTable("routes", (t) => {
      t.increments("id").primary();
      t.string("from_location", 120).notNullable();
      t.string("to_location", 120).notNullable();
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }
  if (!(await db.schema.hasTable("services"))) {
    await db.schema.createTable("services", (t) => {
      t.increments("id").primary();
      t.string("type", 50).notNullable();
      t.string("name", 140).notNullable();
      t.string("poc_name", 120);
      t.string("phone", 40);
      t.string("contact", 40);
      t.string("address", 220).notNullable();
      t.decimal("lat", 10, 7).notNullable();
      t.decimal("lon", 10, 7).notNullable();
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }
  if (!(await db.schema.hasTable("faults"))) {
    await db.schema.createTable("faults", (t) => {
      t.increments("id").primary();
      t.string("name", 150).notNullable().unique();
      t.text("remedy").notNullable();
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }
  if (!(await db.schema.hasTable("fault_spares"))) {
    await db.schema.createTable("fault_spares", (t) => {
      t.increments("id").primary();
      t.integer("fault_id").notNullable().references("id").inTable("faults").onDelete("CASCADE");
      t.string("spare_name", 200).notNullable();
    });
  }
  if (!(await db.schema.hasTable("incidents"))) {
    await db.schema.createTable("incidents", (t) => {
      t.bigInteger("id").primary();
      t.string("user_name", 60).notNullable();
      t.string("veh_no", 60).notNullable();
      t.string("veh_type", 80).notNullable();
      t.decimal("odometer_km", 12, 2);
      t.string("load_condition", 80);
      t.string("severity_level", 80);
      t.string("road_type", 80);
      t.string("speed_before_issue", 50);
      t.string("driver_confidence", 50);
      t.string("fault_category", 120);
      t.string("date", 20);
      t.string("time", 20);
      t.string("route_from", 120);
      t.string("route_to", 120);
      t.decimal("lat", 10, 7);
      t.decimal("lon", 10, 7);
      t.text("auto_remedies_json");
      t.text("auto_spares_json");
      t.text("photo_data_url");
      t.string("photo_shot_type", 80);
      t.string("photo_view_angle", 80);
      t.string("photo_evidence", 40);
      t.timestamp("created_at").defaultTo(db.fn.now()).notNullable();
    });
  }
  if (!(await db.schema.hasTable("incident_faults"))) {
    await db.schema.createTable("incident_faults", (t) => {
      t.increments("id").primary();
      t.bigInteger("incident_id").notNullable().references("id").inTable("incidents").onDelete("CASCADE");
      t.string("fault_type", 120).notNullable();
      t.text("features_json");
    });
  }
  if (!(await db.schema.hasTable("incident_photos"))) {
    await db.schema.createTable("incident_photos", (t) => {
      t.increments("id").primary();
      t.bigInteger("incident_id").notNullable().references("id").inTable("incidents").onDelete("CASCADE");
      t.text("data_url").notNullable();
      t.string("shot_type", 80);
      t.string("view_angle", 80);
      t.string("evidence", 40);
    });
  }
  if (!(await db.schema.hasTable("speed_logs"))) {
    await db.schema.createTable("speed_logs", (t) => {
      t.increments("id").primary();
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

async function seedReferenceData() {
  if (!countRow(await db("routes").count({ c: "*" }).first())) {
    await db("routes").insert([
      { from_location: "Delhi Cantonment", to_location: "Ambala" },
      { from_location: "Ambala", to_location: "Pathankot" },
      { from_location: "Jaipur", to_location: "Jodhpur" },
      { from_location: "Pune", to_location: "Ahmednagar" }
    ]);
  }
  if (!countRow(await db("services").count({ c: "*" }).first())) {
    await db("services").insert([
      { type: "army_det", name: "Army Detachment Alpha", poc_name: "Duty Officer A", phone: "9001001001", contact: "9001001001", address: "Delhi Cantt Sector A", lat: 28.5902, lon: 77.1339 },
      { type: "military_recovery", name: "Military Recovery Unit Bravo", poc_name: "Recovery Officer B", phone: "9001001002", contact: "9001001002", address: "Meerut Bypass Node", lat: 28.9845, lon: 77.7064 },
      { type: "civil_repair", name: "Shakti Heavy Repairs", poc_name: "Service Manager", phone: "9001001003", contact: "9001001003", address: "NH44 Murthal", lat: 28.9346, lon: 77.0912 },
      { type: "civil_recovery", name: "Northline Recovery Services", poc_name: "Dispatch Lead", phone: "9001001004", contact: "9001001004", address: "Panipat Industrial Belt", lat: 29.3909, lon: 76.9635 }
    ]);
  }
  if (!countRow(await db("faults").count({ c: "*" }).first())) {
    const defaults = {
      "Engine Overheating": { remedy: "Stop vehicle in safe zone, cool engine, check coolant circulation and radiator blockage.", spares: ["Coolant Hose", "Radiator Cap", "Thermostat Valve"] },
      "Brake Pressure Failure": { remedy: "Inspect brake fluid line pressure and master cylinder seals before moving.", spares: ["Brake Fluid", "Master Cylinder Kit", "Hydraulic Seal Set"] },
      "Track / Suspension Damage": { remedy: "Stabilize platform and inspect bogie wheels, track pins, and torsion assemblies.", spares: ["Track Pin Set", "Road Wheel Bearing", "Suspension Bush Kit"] },
      "Electrical Power Loss": { remedy: "Check battery bus, alternator output, fuse line, and cable continuity.", spares: ["Heavy Fuse Set", "Battery Terminal Kit", "Alternator Belt"] }
    };
    await db.transaction(async (trx) => {
      for (const [name, info] of Object.entries(defaults)) {
        const faultId = await insertFaultAndGetId(trx, { name, remedy: info.remedy });
        for (const spare of info.spares) {
          await trx("fault_spares").insert({ fault_id: faultId, spare_name: spare });
        }
      }
    });
  }
}

async function countAdmins() {
  return countRow(await db("users").where({ role: "admin" }).count({ c: "*" }).first());
}

async function ensureBootstrapAdmin() {
  if (!BOOTSTRAP_ADMIN_USERNAME || !BOOTSTRAP_ADMIN_PASSWORD) return;
  if (await countAdmins()) return;
  const username = cleanUsername(BOOTSTRAP_ADMIN_USERNAME);
  if (!username) return;
  await db("users").insert({ username, password_hash: bcrypt.hashSync(BOOTSTRAP_ADMIN_PASSWORD, 12), role: "admin" });
}

async function initDb() {
  await createTables();
  await seedReferenceData();
  await ensureBootstrapAdmin();
}

function cloudinaryEnabled() {
  return Boolean(CLOUDINARY_CLOUD_NAME && CLOUDINARY_API_KEY && CLOUDINARY_API_SECRET);
}

function supabaseStorageEnabled() {
  return Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY && SUPABASE_STORAGE_BUCKET);
}

function photoStorageEnabled() {
  return cloudinaryEnabled() || supabaseStorageEnabled();
}

function parseDataUrl(dataUrl) {
  const match = String(dataUrl || "").match(/^data:([^;,]+);base64,(.+)$/);
  if (!match) throw new Error("Invalid photo payload.");
  return {
    mimeType: match[1].toLowerCase(),
    buffer: Buffer.from(match[2], "base64")
  };
}

function extensionForMime(mimeType) {
  if (mimeType === "image/jpeg") return "jpg";
  if (mimeType === "image/png") return "png";
  if (mimeType === "image/webp") return "webp";
  if (mimeType === "image/gif") return "gif";
  throw new Error(`Unsupported photo type: ${mimeType}`);
}

function supabasePublicUrl(objectPath) {
  return `${SUPABASE_URL}/storage/v1/object/public/${encodeURIComponent(SUPABASE_STORAGE_BUCKET)}/${objectPath.split("/").map(encodeURIComponent).join("/")}`;
}

function cloudinarySignature(params) {
  const pairs = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== null && String(v) !== "")
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  return crypto.createHash("sha1").update(`${pairs}${CLOUDINARY_API_SECRET}`).digest("hex");
}

async function uploadImageToCloudinary(dataUrl, incidentId, index) {
  const timestamp = Math.floor(Date.now() / 1000);
  const publicId = `incident_${incidentId}_${index}_${Date.now()}`;
  const signature = cloudinarySignature({ folder: CLOUDINARY_FOLDER, public_id: publicId, timestamp });

  const form = new FormData();
  form.append("file", dataUrl);
  form.append("api_key", CLOUDINARY_API_KEY);
  form.append("timestamp", String(timestamp));
  form.append("folder", CLOUDINARY_FOLDER);
  form.append("public_id", publicId);
  form.append("signature", signature);

  const url = `https://api.cloudinary.com/v1_1/${CLOUDINARY_CLOUD_NAME}/image/upload`;
  const resp = await fetch(url, { method: "POST", body: form });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.secure_url) throw new Error(data?.error?.message || "Photo upload failed");
  return String(data.secure_url);
}

async function uploadImageToSupabaseStorage(dataUrl, incidentId, index) {
  const { mimeType, buffer } = parseDataUrl(dataUrl);
  const extension = extensionForMime(mimeType);
  const objectPath = `${SUPABASE_STORAGE_FOLDER}/incident_${incidentId}_${index}_${Date.now()}.${extension}`;
  const uploadUrl = `${SUPABASE_URL}/storage/v1/object/${encodeURIComponent(SUPABASE_STORAGE_BUCKET)}/${objectPath.split("/").map(encodeURIComponent).join("/")}`;
  const resp = await fetch(uploadUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
      apikey: SUPABASE_SERVICE_ROLE_KEY,
      "Content-Type": mimeType,
      "x-upsert": "true"
    },
    body: buffer
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data?.message || data?.error || "Photo upload failed");
  return supabasePublicUrl(objectPath);
}

async function uploadIncidentPhoto(dataUrl, incidentId, index) {
  if (supabaseStorageEnabled()) {
    return uploadImageToSupabaseStorage(dataUrl, incidentId, index);
  }
  if (cloudinaryEnabled()) {
    return uploadImageToCloudinary(dataUrl, incidentId, index);
  }
  throw new Error("Photo storage is not configured on server.");
}

function validateDbPayload(payload) {
  if (!payload || typeof payload !== "object") return { ok: false, error: "Invalid payload." };
  if (!Array.isArray(payload.routes) || !Array.isArray(payload.services) || !Array.isArray(payload.incidents)) {
    return { ok: false, error: "Invalid payload shape." };
  }
  if (!payload.faultCatalog || typeof payload.faultCatalog !== "object" || Array.isArray(payload.faultCatalog)) {
    return { ok: false, error: "faultCatalog must be an object." };
  }
  return { ok: true };
}

function decryptCoordinateField(value, dataKey, fieldName) {
  if (value === null || value === undefined || value === "") return null;
  if (looksLikeEncrypted(value)) {
    const decrypted = decryptTextForSession(value, dataKey);
    const num = asNum(decrypted);
    if (num === null) throw new Error(`Invalid encrypted ${fieldName}.`);
    return num;
  }
  const num = asNum(value);
  if (num === null) throw new Error(`${fieldName} must be encrypted.`);
  return num;
}

function decryptDbPayloadCoordinates(payload, dataKey) {
  if (!payload || typeof payload !== "object") return payload;
  const next = {
    ...payload,
    services: toArray(payload.services, []).map((service) => ({
      ...service,
      lat: decryptCoordinateField(service?.lat, dataKey, "service latitude"),
      lon: decryptCoordinateField(service?.lon, dataKey, "service longitude")
    })),
    incidents: toArray(payload.incidents, []).map((incident) => ({
      ...incident,
      lat: incident?.lat === null || incident?.lat === undefined || incident?.lat === "" ? null : decryptCoordinateField(incident.lat, dataKey, "incident latitude"),
      lon: incident?.lon === null || incident?.lon === undefined || incident?.lon === "" ? null : decryptCoordinateField(incident.lon, dataKey, "incident longitude")
    }))
  };
  return next;
}

function encryptDbPayloadCoordinates(payload, dataKey) {
  return {
    ...payload,
    services: toArray(payload.services, []).map((service) => ({
      ...service,
      lat: encryptTextForSession(String(service.lat), dataKey),
      lon: encryptTextForSession(String(service.lon), dataKey)
    })),
    incidents: toArray(payload.incidents, []).map((incident) => ({
      ...incident,
      lat: incident.lat === null || incident.lat === undefined ? null : encryptTextForSession(String(incident.lat), dataKey),
      lon: incident.lon === null || incident.lon === undefined ? null : encryptTextForSession(String(incident.lon), dataKey)
    }))
  };
}

function validateIncidentPayload(input, authUser) {
  if (!input || typeof input !== "object") return { ok: false, error: "Invalid incident payload." };
  const vehNo = cleanText(input.vehNo, 60);
  const vehType = cleanText(input.vehType, 80);
  const faultCategory = cleanText(input.faultCategory, 120);
  const loadCondition = cleanText(input.loadCondition, 80);
  const severityLevel = cleanText(input.severityLevel, 80);
  const roadType = cleanText(input.roadType, 80);
  const speedBeforeIssue = cleanText(input.speedBeforeIssue, 50);
  const driverConfidence = cleanText(input.driverConfidence, 50);
  if (!vehNo || !vehType || !faultCategory || !loadCondition || !severityLevel || !roadType || !speedBeforeIssue || !driverConfidence) {
    return { ok: false, error: "Missing required incident fields." };
  }

  const inFaultRows = toArray(input.faultRows, []);
  const faultRows = inFaultRows.length
    ? inFaultRows.map((r) => ({ faultType: cleanText(r?.faultType, 120), features: uniqueStrings(r?.features, 40, 140) })).filter((r) => r.faultType)
    : uniqueStrings(input.faultTypes, 20, 120).map((ft) => ({ faultType: ft, features: uniqueStrings(input.features, 40, 140) }));
  if (!faultRows.length) return { ok: false, error: "At least one fault is required." };

  const photos = toArray(input.photos, []).slice(0, 8).map((p) => ({
    dataUrl: cleanText(p?.dataUrl, 20_000_000),
    shotType: cleanText(p?.shotType, 80),
    viewAngle: cleanText(p?.viewAngle, 80),
    evidence: cleanText(p?.evidence, 40)
  })).filter((p) => p.dataUrl && p.dataUrl.startsWith("data:image/"));

  const lat = asNum(input.lat);
  const lon = asNum(input.lon);
  if (lat !== null && (lat < -90 || lat > 90)) return { ok: false, error: "Invalid latitude." };
  if (lon !== null && (lon < -180 || lon > 180)) return { ok: false, error: "Invalid longitude." };

  return {
    ok: true,
    incident: {
      id: Number(input.id) || Date.now(),
      user: cleanText(authUser, 60),
      vehNo, vehType,
      odometerKm: asNum(input.odometerKm),
      loadCondition, severityLevel, roadType, speedBeforeIssue, driverConfidence, faultCategory,
      date: cleanText(input.date, 20),
      time: cleanText(input.time, 20),
      faultType: faultRows[0].faultType,
      faultTypes: [...new Set(faultRows.map((r) => r.faultType))],
      features: [...new Set(faultRows.flatMap((r) => r.features))],
      faultRows,
      autoRemedies: uniqueStrings(input.autoRemedies, 50, 400),
      autoSpares: uniqueStrings(input.autoSpares, 100, 200),
      photos,
      photoDataUrl: "",
      photoShotType: photos[0]?.shotType || null,
      photoViewAngle: photos[0]?.viewAngle || null,
      photoEvidence: photos[0]?.evidence || null,
      routeFrom: cleanText(input.routeFrom, 120),
      routeTo: cleanText(input.routeTo, 120),
      lat,
      lon
    }
  };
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

async function getDbPayload() {
  const routes = (await db("routes").select("from_location", "to_location").orderBy("id", "asc"))
    .map((r) => ({ from: r.from_location, to: r.to_location }));

  const services = (await db("services").select("type", "name", "poc_name", "phone", "contact", "address", "lat", "lon").orderBy("id", "asc"))
    .map((s) => ({ type: s.type, name: s.name, pocName: s.poc_name || "", phone: s.phone || s.contact || "", contact: s.contact || s.phone || "", address: s.address, lat: Number(s.lat), lon: Number(s.lon) }));

  const faultRows = await db("faults").select("id", "name", "remedy").orderBy("id", "asc");
  const spareRows = await db("fault_spares").select("fault_id", "spare_name").orderBy("id", "asc");
  const sparesByFault = {};
  spareRows.forEach((s) => {
    if (!sparesByFault[s.fault_id]) sparesByFault[s.fault_id] = [];
    sparesByFault[s.fault_id].push(s.spare_name);
  });
  const faultCatalog = {};
  faultRows.forEach((f) => { faultCatalog[f.name] = { remedy: f.remedy, spares: sparesByFault[f.id] || [] }; });

  const incidentRows = await db("incidents").select("*").orderBy("id", "desc");
  const incidentFaultRows = await db("incident_faults").select("incident_id", "fault_type", "features_json").orderBy("id", "asc");
  const incidentPhotoRows = await db("incident_photos").select("incident_id", "data_url", "shot_type", "view_angle", "evidence").orderBy("id", "asc");

  const faultsByIncident = {};
  incidentFaultRows.forEach((r) => {
    if (!faultsByIncident[r.incident_id]) faultsByIncident[r.incident_id] = [];
    faultsByIncident[r.incident_id].push({ faultType: r.fault_type, features: toArray(parseJson(r.features_json, []), []) });
  });

  const photosByIncident = {};
  incidentPhotoRows.forEach((p) => {
    if (!photosByIncident[p.incident_id]) photosByIncident[p.incident_id] = [];
    photosByIncident[p.incident_id].push({ dataUrl: p.data_url, photoUrl: p.data_url, shotType: p.shot_type || "", viewAngle: p.view_angle || "", evidence: p.evidence || "" });
  });

  const incidents = incidentRows.map((row) => {
    const fr = faultsByIncident[row.id] || [];
    const ft = fr.map((x) => x.faultType).filter(Boolean);
    const features = [...new Set(fr.flatMap((x) => toArray(x.features, [])))];
    const photos = photosByIncident[row.id] || [];
    return {
      id: Number(row.id), user: row.user_name, vehNo: row.veh_no, vehType: row.veh_type,
      odometerKm: row.odometer_km === null ? null : Number(row.odometer_km),
      loadCondition: row.load_condition, severityLevel: row.severity_level, roadType: row.road_type,
      speedBeforeIssue: row.speed_before_issue, driverConfidence: row.driver_confidence, faultCategory: row.fault_category,
      date: row.date, time: row.time,
      faultType: ft[0] || "", faultTypes: ft, features, faultRows: fr,
      autoRemedies: toArray(parseJson(row.auto_remedies_json, []), []),
      autoSpares: toArray(parseJson(row.auto_spares_json, []), []),
      photos,
      photoDataUrl: row.photo_data_url || (photos[0] ? photos[0].dataUrl : ""),
      photoShotType: row.photo_shot_type || (photos[0] ? photos[0].shotType : null),
      photoViewAngle: row.photo_view_angle || (photos[0] ? photos[0].viewAngle : null),
      photoEvidence: row.photo_evidence || (photos[0] ? photos[0].evidence : null),
      routeFrom: row.route_from, routeTo: row.route_to,
      lat: row.lat === null ? null : Number(row.lat), lon: row.lon === null ? null : Number(row.lon)
    };
  });

  const speedLogRows = await db("speed_logs").select("*").orderBy("id", "desc");
  const speedLogs = speedLogRows.map((r) => ({
    id: Number(r.id),
    userId: r.user_name,
    date: r.date || "",
    startAt: r.start_at,
    stopAt: r.stop_at,
    averageSpeedKmh: r.average_speed_kmh === null ? 0 : Number(r.average_speed_kmh),
    above60Count: Number(r.above_60_count || 0),
    sampleCount: Number(r.sample_count || 0)
  }));

  return { routes, services, faultCatalog, incidents, speedLogs };
}

async function insertIncident(incident) {
  await db.transaction(async (trx) => {
    await trx("incidents").insert({
      id: incident.id, user_name: incident.user, veh_no: incident.vehNo, veh_type: incident.vehType,
      odometer_km: incident.odometerKm ?? null, load_condition: incident.loadCondition || null,
      severity_level: incident.severityLevel || null, road_type: incident.roadType || null,
      speed_before_issue: incident.speedBeforeIssue || null, driver_confidence: incident.driverConfidence || null,
      fault_category: incident.faultCategory || null, date: incident.date || null, time: incident.time || null,
      route_from: incident.routeFrom || null, route_to: incident.routeTo || null,
      lat: incident.lat ?? null, lon: incident.lon ?? null,
      auto_remedies_json: JSON.stringify(toArray(incident.autoRemedies, [])),
      auto_spares_json: JSON.stringify(toArray(incident.autoSpares, [])),
      photo_data_url: incident.photoDataUrl || null,
      photo_shot_type: incident.photoShotType || null,
      photo_view_angle: incident.photoViewAngle || null,
      photo_evidence: incident.photoEvidence || null
    });

    for (const fr of toArray(incident.faultRows, [])) {
      if (!fr?.faultType) continue;
      await trx("incident_faults").insert({ incident_id: incident.id, fault_type: fr.faultType, features_json: JSON.stringify(toArray(fr.features, [])) });
    }
    for (const p of toArray(incident.photos, [])) {
      if (!p?.photoUrl) continue;
      await trx("incident_photos").insert({ incident_id: incident.id, data_url: p.photoUrl, shot_type: p.shotType || null, view_angle: p.viewAngle || null, evidence: p.evidence || null });
    }
  });
}
async function replaceDbFromPayload(payload) {
  const routes = toArray(payload.routes, []);
  const services = toArray(payload.services, []);
  const faultCatalog = payload.faultCatalog && typeof payload.faultCatalog === "object" ? payload.faultCatalog : {};
  const incidents = toArray(payload.incidents, []);
  const speedLogs = toArray(payload.speedLogs, []);

  await db.transaction(async (trx) => {
    await trx("speed_logs").del();
    await trx("incident_photos").del();
    await trx("incident_faults").del();
    await trx("incidents").del();
    await trx("fault_spares").del();
    await trx("faults").del();
    await trx("services").del();
    await trx("routes").del();

    for (const r of routes) {
      const from = cleanText(r?.from, 120);
      const to = cleanText(r?.to, 120);
      if (from && to) await trx("routes").insert({ from_location: from, to_location: to });
    }

    for (const s of services) {
      const lat = asNum(s?.lat); const lon = asNum(s?.lon);
      const name = cleanText(s?.name, 140); const address = cleanText(s?.address, 220);
      if (!name || !address || lat === null || lon === null) continue;
      await trx("services").insert({
        type: cleanText(s?.type, 50) || "civil_repair",
        name,
        poc_name: cleanText(s?.pocName, 120),
        phone: cleanText(s?.phone || s?.contact, 40),
        contact: cleanText(s?.contact || s?.phone, 40),
        address, lat, lon
      });
    }

    for (const [name, info] of Object.entries(faultCatalog)) {
      const faultName = cleanText(name, 150);
      const remedy = cleanText(info?.remedy, 2000);
      if (!faultName || !remedy) continue;
      const faultId = await insertFaultAndGetId(trx, { name: faultName, remedy });
      for (const spare of uniqueStrings(info?.spares, 120, 200)) {
        await trx("fault_spares").insert({ fault_id: faultId, spare_name: spare });
      }
    }

    for (const item of incidents) {
      const id = Number(item?.id) || Date.now() + Math.floor(Math.random() * 1000);
      const userName = cleanText(item?.user, 60);
      const vehNo = cleanText(item?.vehNo, 60);
      const vehType = cleanText(item?.vehType, 80);
      if (!userName || !vehNo || !vehType) continue;

      await trx("incidents").insert({
        id, user_name: userName, veh_no: vehNo, veh_type: vehType,
        odometer_km: asNum(item?.odometerKm), load_condition: cleanText(item?.loadCondition, 80) || null,
        severity_level: cleanText(item?.severityLevel, 80) || null, road_type: cleanText(item?.roadType, 80) || null,
        speed_before_issue: cleanText(item?.speedBeforeIssue, 50) || null, driver_confidence: cleanText(item?.driverConfidence, 50) || null,
        fault_category: cleanText(item?.faultCategory, 120) || null, date: cleanText(item?.date, 20) || null, time: cleanText(item?.time, 20) || null,
        route_from: cleanText(item?.routeFrom, 120) || null, route_to: cleanText(item?.routeTo, 120) || null,
        lat: asNum(item?.lat), lon: asNum(item?.lon),
        auto_remedies_json: JSON.stringify(uniqueStrings(item?.autoRemedies, 50, 400)),
        auto_spares_json: JSON.stringify(uniqueStrings(item?.autoSpares, 100, 200)),
        photo_data_url: cleanText(item?.photoDataUrl, 4000) || null,
        photo_shot_type: cleanText(item?.photoShotType, 80) || null,
        photo_view_angle: cleanText(item?.photoViewAngle, 80) || null,
        photo_evidence: cleanText(item?.photoEvidence, 40) || null
      });

      const faultRows = toArray(item?.faultRows, []).map((fr) => ({ faultType: cleanText(fr?.faultType, 120), features: uniqueStrings(fr?.features, 40, 140) })).filter((fr) => fr.faultType);
      for (const fr of faultRows) {
        await trx("incident_faults").insert({ incident_id: id, fault_type: fr.faultType, features_json: JSON.stringify(fr.features) });
      }
      const photos = toArray(item?.photos, []).map((p) => ({ photoUrl: cleanText(p?.photoUrl || p?.dataUrl, 4000), shotType: cleanText(p?.shotType, 80), viewAngle: cleanText(p?.viewAngle, 80), evidence: cleanText(p?.evidence, 40) })).filter((p) => p.photoUrl);
      for (const p of photos) {
        await trx("incident_photos").insert({ incident_id: id, data_url: p.photoUrl, shot_type: p.shotType || null, view_angle: p.viewAngle || null, evidence: p.evidence || null });
      }
    }

    for (const item of speedLogs) {
      const userName = cleanText(item?.userId || item?.user, 60);
      const startAt = cleanText(item?.startAt, 40);
      const stopAt = cleanText(item?.stopAt, 40);
      if (!userName || !startAt || !stopAt) continue;
      await trx("speed_logs").insert({
        user_name: userName,
        date: cleanText(item?.date, 20) || cleanText(startAt, 20) || null,
        start_at: startAt,
        stop_at: stopAt,
        average_speed_kmh: Math.max(0, Number(item?.averageSpeedKmh || item?.averageSpeed || 0)) || 0,
        above_60_count: Math.max(0, Math.floor(Number(item?.above60Count || item?.over60Count || 0))) || 0,
        sample_count: Math.max(0, Math.floor(Number(item?.sampleCount || 0))) || 0
      });
    }
  });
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
    const dataKey = randomB64(32);
    const token = jwt.sign({ username: row.username, role, csrfToken, dataKey }, JWT_SECRET, { expiresIn: "12h" });
    res.json({ token, username: row.username, role, csrfToken, dataKey });
  } catch {
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/security/public-key", (_req, res) => {
  res.json({ algorithm: "rsa-oaep-sha256", publicKey: LOGIN_KEY_PAIR.publicKey });
});

app.get("/api/db", requireAuth, async (_req, res) => {
  try { res.json(encryptDbPayloadCoordinates(await getDbPayload(), _req.user.dataKey)); } catch { res.status(500).json({ error: "Could not load database" }); }
});

app.post("/api/db", requireAuth, requireCsrf, rejectSqlInjection, requireEditorOrAdmin, async (req, res) => {
  let decryptedPayload;
  try {
    decryptedPayload = decryptDbPayloadCoordinates(req.body, req.user.dataKey);
  } catch (err) {
    return res.status(400).json({ error: err?.message || "Invalid encrypted coordinates." });
  }
  const chk = validateDbPayload(decryptedPayload);
  if (!chk.ok) return res.status(400).json({ error: chk.error });
  try { await replaceDbFromPayload(decryptedPayload || {}); res.json({ ok: true }); } catch { res.status(500).json({ error: "Could not save database" }); }
});

app.post("/api/faults", requireAuth, requireCsrf, rejectSqlInjection, requireEditorOrAdmin, async (req, res) => {
  try {
    const fault = await upsertFaultCatalogEntry(req.body?.name, req.body);
    res.json({ ok: true, fault });
  } catch (err) {
    const message = err?.message || "Could not save fault";
    const status = message === "Fault name and remedy are required." ? 400 : 500;
    res.status(status).json({ error: message });
  }
});

app.delete("/api/faults/:name", requireAuth, requireCsrf, rejectSqlInjection, requireEditorOrAdmin, async (req, res) => {
  try {
    const deleted = await deleteFaultCatalogEntry(req.params.name);
    if (!deleted) return res.status(404).json({ error: "Fault not found" });
    res.json({ ok: true, deleted: Number(deleted) });
  } catch (err) {
    const message = err?.message || "Could not delete fault";
    const status = message === "Fault name is required." ? 400 : 500;
    res.status(status).json({ error: message });
  }
});

app.get("/api/users", requireAuth, requireAdmin, async (_req, res) => {
  try {
    const users = await db("users").select("username", "role", "created_at").orderByRaw("CASE role WHEN 'admin' THEN 0 WHEN 'editor' THEN 1 ELSE 2 END").orderBy("username", "asc");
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

app.post("/api/incidents", requireAuth, requireCsrf, rejectSqlInjection, async (req, res) => {
  let incidentPayload;
  try {
    incidentPayload = {
      ...req.body,
      lat: req.body?.lat === null || req.body?.lat === undefined || req.body?.lat === "" ? null : decryptCoordinateField(req.body.lat, req.user.dataKey, "incident latitude"),
      lon: req.body?.lon === null || req.body?.lon === undefined || req.body?.lon === "" ? null : decryptCoordinateField(req.body.lon, req.user.dataKey, "incident longitude")
    };
  } catch (err) {
    return res.status(400).json({ error: err?.message || "Invalid encrypted incident coordinates." });
  }
  const check = validateIncidentPayload(incidentPayload, req.user.username);
  if (!check.ok) return res.status(400).json({ error: check.error });

  try {
    const incident = check.incident;
    let uploadedPhotos = [];
    const photoUploadErrors = [];
    if (incident.photos.length) {
      if (!photoStorageEnabled()) {
        photoUploadErrors.push("Photo storage is not configured on server. Configure Supabase Storage or Cloudinary.");
      } else {
        for (let i = 0; i < incident.photos.length; i += 1) {
          const p = incident.photos[i];
          try {
            const url = await uploadIncidentPhoto(p.dataUrl, incident.id, i + 1);
            uploadedPhotos.push({ photoUrl: url, shotType: p.shotType || "", viewAngle: p.viewAngle || "", evidence: p.evidence || "" });
          } catch (err) {
            photoUploadErrors.push(`Photo ${i + 1}: ${err?.message || "upload failed"}`);
          }
        }
      }
    }

    incident.photos = uploadedPhotos;
    incident.photoDataUrl = uploadedPhotos[0]?.photoUrl || "";
    incident.photoShotType = uploadedPhotos[0]?.shotType || null;
    incident.photoViewAngle = uploadedPhotos[0]?.viewAngle || null;
    incident.photoEvidence = uploadedPhotos[0]?.evidence || null;

    if (await db("incidents").select("id").where({ id: incident.id }).first()) {
      incident.id = Date.now() + Math.floor(Math.random() * 1000);
    }

    await insertIncident(incident);
    res.json({ ok: true, id: incident.id, photoCount: uploadedPhotos.length, photoUploadErrors });
  } catch (err) {
    res.status(500).json({ error: err?.message || "Incident save failed" });
  }
});

app.post("/api/speed-logs", requireAuth, requireCsrf, rejectSqlInjection, async (req, res) => {
  const check = validateSpeedLogPayload(req.body, req.user.username);
  if (!check.ok) return res.status(400).json({ error: check.error });
  try {
    const s = check.speedLog;
    const inserted = await db("speed_logs").insert({
      user_name: s.userId,
      date: s.date || null,
      start_at: s.startAt,
      stop_at: s.stopAt,
      average_speed_kmh: s.averageSpeedKmh,
      above_60_count: s.above60Count,
      sample_count: s.sampleCount
    }).returning?.("id");
    res.json({ ok: true, id: Array.isArray(inserted) ? inserted[0]?.id ?? inserted[0] : null });
  } catch {
    try {
      await db("speed_logs").insert({
        user_name: check.speedLog.userId,
        date: check.speedLog.date || null,
        start_at: check.speedLog.startAt,
        stop_at: check.speedLog.stopAt,
        average_speed_kmh: check.speedLog.averageSpeedKmh,
        above_60_count: check.speedLog.above60Count,
        sample_count: check.speedLog.sampleCount
      });
      res.json({ ok: true });
    } catch {
      res.status(500).json({ error: "Could not save speed log" });
    }
  }
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, now: new Date().toISOString() });
});

(async () => {
  try {
    if (!SKIP_DB_INIT) {
      await initDb();
    } else {
      console.warn("Warning: SKIP_DB_INIT=true. Server started without database initialization.");
    }
    if (JWT_SECRET === "cmrg-dev-secret") {
      console.warn("Warning: JWT_SECRET is using default dev value. Set a strong JWT_SECRET in production.");
    }
    const tlsOptions = loadTlsOptions();

    if (tlsOptions) {
      https.createServer(tlsOptions, app).listen(HTTPS_PORT, () => {
        console.log(`CMRG HTTPS server running on https://localhost:${HTTPS_PORT}`);
        console.log(`Database engine: ${DB_CLIENT}`);
      });

      if (FORCE_HTTPS) {
        http.createServer((req, res) => {
          const host = req.headers.host || `localhost:${HTTP_PORT}`;
          const targetHost = host.replace(/:\d+$/, `:${HTTPS_PORT}`);
          res.statusCode = 308;
          res.setHeader("Location", `https://${targetHost}${req.url || "/"}`);
          res.end();
        }).listen(HTTP_PORT, () => {
          console.log(`HTTP redirect server running on http://localhost:${HTTP_PORT} -> https://localhost:${HTTPS_PORT}`);
        });
      }
    } else {
      app.listen(PORT, () => {
        console.log(`CMRG server running on http://localhost:${PORT}`);
        console.log(`Database engine: ${DB_CLIENT}`);
        if (FORCE_HTTPS) {
          console.warn("FORCE_HTTPS is enabled but TLS cert material is not set. Native HTTPS is not active.");
        }
      });
    }
  } catch (err) {
    console.error("Failed to start server:", err?.message || err);
    process.exit(1);
  }
})();
