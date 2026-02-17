const path = require("path");
const crypto = require("crypto");
const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || "cmrg-dev-secret";
const DB_FILE = process.env.DB_PATH || path.join(__dirname, "cmrg.sqlite");
const DB_JSON_LIMIT = process.env.DB_JSON_LIMIT || "25mb";

const CLOUDINARY_CLOUD_NAME = process.env.CLOUDINARY_CLOUD_NAME || "";
const CLOUDINARY_API_KEY = process.env.CLOUDINARY_API_KEY || "";
const CLOUDINARY_API_SECRET = process.env.CLOUDINARY_API_SECRET || "";
const CLOUDINARY_FOLDER = process.env.CLOUDINARY_FOLDER || "cmrg";

const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

app.use(express.json({ limit: DB_JSON_LIMIT }));
app.use(express.static(__dirname));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many login attempts. Please try again later." }
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Too many requests. Please try again later." }
});

app.use("/api", apiLimiter);

function toArray(value, fallback = []) {
  return Array.isArray(value) ? value : fallback;
}

function parseJson(value, fallback) {
  if (!value) return fallback;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function cleanText(value, maxLen = 200) {
  const v = String(value ?? "").trim();
  return v.slice(0, maxLen);
}

function normalizeStringArray(arr, maxItems = 30, maxLen = 200) {
  return [...new Set(
    toArray(arr, [])
      .map((x) => cleanText(x, maxLen))
      .filter(Boolean)
      .slice(0, maxItems)
  )];
}

function asNullableNumber(value) {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function validateDbPayload(payload) {
  if (!payload || typeof payload !== "object") return { ok: false, error: "Invalid payload." };
  if (!Array.isArray(payload.routes)) return { ok: false, error: "routes must be an array." };
  if (!Array.isArray(payload.services)) return { ok: false, error: "services must be an array." };
  if (!payload.faultCatalog || typeof payload.faultCatalog !== "object" || Array.isArray(payload.faultCatalog)) {
    return { ok: false, error: "faultCatalog must be an object." };
  }
  if (!Array.isArray(payload.incidents)) return { ok: false, error: "incidents must be an array." };
  if (payload.routes.length > 2000 || payload.services.length > 5000 || payload.incidents.length > 20000) {
    return { ok: false, error: "Payload is too large." };
  }
  return { ok: true };
}

function validateIncidentPayload(input, authUser) {
  if (!input || typeof input !== "object") {
    return { ok: false, error: "Invalid incident payload." };
  }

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

  const faultRowsIn = toArray(input.faultRows, []);
  const fallbackFaultTypes = normalizeStringArray(input.faultTypes, 20, 120);
  const faultRows = faultRowsIn.length
    ? faultRowsIn.map((row) => ({
      faultType: cleanText(row?.faultType, 120),
      features: normalizeStringArray(row?.features, 40, 140)
    })).filter((row) => row.faultType)
    : fallbackFaultTypes.map((ft) => ({
      faultType: ft,
      features: normalizeStringArray(input.features, 40, 140)
    }));

  if (!faultRows.length) {
    return { ok: false, error: "At least one fault is required." };
  }

  const photos = toArray(input.photos, []).slice(0, 8).map((p) => ({
    dataUrl: cleanText(p?.dataUrl, 20_000_000),
    shotType: cleanText(p?.shotType, 80),
    viewAngle: cleanText(p?.viewAngle, 80),
    evidence: cleanText(p?.evidence, 40)
  }));

  const validPhotos = photos.filter((p) => p.dataUrl && p.dataUrl.startsWith("data:image/"));
  if (toArray(input.photos, []).length && !validPhotos.length) {
    return { ok: false, error: "Invalid photo format. Use image files only." };
  }

  const lat = asNullableNumber(input.lat);
  const lon = asNullableNumber(input.lon);
  if (lat !== null && (lat < -90 || lat > 90)) return { ok: false, error: "Invalid latitude." };
  if (lon !== null && (lon < -180 || lon > 180)) return { ok: false, error: "Invalid longitude." };

  const incident = {
    id: Number(input.id) || Date.now(),
    user: cleanText(authUser, 60),
    vehNo,
    vehType,
    odometerKm: asNullableNumber(input.odometerKm),
    loadCondition,
    severityLevel,
    roadType,
    speedBeforeIssue,
    driverConfidence,
    faultCategory,
    date: cleanText(input.date, 20),
    time: cleanText(input.time, 20),
    faultType: faultRows[0].faultType,
    faultTypes: [...new Set(faultRows.map((r) => r.faultType))],
    features: [...new Set(faultRows.flatMap((r) => r.features))],
    faultRows,
    autoRemedies: normalizeStringArray(input.autoRemedies, 50, 400),
    autoSpares: normalizeStringArray(input.autoSpares, 100, 200),
    photos: validPhotos,
    photoDataUrl: "",
    photoShotType: validPhotos[0]?.shotType || null,
    photoViewAngle: validPhotos[0]?.viewAngle || null,
    photoEvidence: validPhotos[0]?.evidence || null,
    routeFrom: cleanText(input.routeFrom, 120),
    routeTo: cleanText(input.routeTo, 120),
    lat,
    lon
  };

  return { ok: true, incident };
}

function cloudinaryEnabled() {
  return Boolean(CLOUDINARY_CLOUD_NAME && CLOUDINARY_API_KEY && CLOUDINARY_API_SECRET);
}

function cloudinarySignature(params) {
  const pairs = Object.entries(params)
    .filter(([, value]) => value !== undefined && value !== null && String(value) !== "")
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  return crypto.createHash("sha1").update(`${pairs}${CLOUDINARY_API_SECRET}`).digest("hex");
}

async function uploadImageToCloudinary(dataUrl, incidentId, index) {
  const timestamp = Math.floor(Date.now() / 1000);
  const publicId = `${CLOUDINARY_FOLDER}/incident_${incidentId}_${index}_${Date.now()}`;
  const signParams = { folder: CLOUDINARY_FOLDER, public_id: publicId, timestamp };
  const signature = cloudinarySignature(signParams);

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
  if (!resp.ok || !data.secure_url) {
    throw new Error(data?.error?.message || "Photo upload failed");
  }
  return String(data.secure_url);
}

async function uploadIncidentPhotos(incident) {
  if (!incident.photos.length) return [];
  if (!cloudinaryEnabled()) {
    throw new Error("Photo storage is not configured on server.");
  }
  const uploaded = [];
  for (let i = 0; i < incident.photos.length; i += 1) {
    const p = incident.photos[i];
    const url = await uploadImageToCloudinary(p.dataUrl, incident.id, i + 1);
    uploaded.push({
      photoUrl: url,
      shotType: p.shotType || "",
      viewAngle: p.viewAngle || "",
      evidence: p.evidence || ""
    });
  }
  return uploaded;
}

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS routes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      from_location TEXT NOT NULL,
      to_location TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS services (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      type TEXT NOT NULL,
      name TEXT NOT NULL,
      poc_name TEXT,
      phone TEXT,
      contact TEXT,
      address TEXT NOT NULL,
      lat REAL NOT NULL,
      lon REAL NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS faults (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      remedy TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS fault_spares (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      fault_id INTEGER NOT NULL,
      spare_name TEXT NOT NULL,
      FOREIGN KEY(fault_id) REFERENCES faults(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id INTEGER PRIMARY KEY,
      user_name TEXT NOT NULL,
      veh_no TEXT NOT NULL,
      veh_type TEXT NOT NULL,
      odometer_km REAL,
      load_condition TEXT,
      severity_level TEXT,
      road_type TEXT,
      speed_before_issue TEXT,
      driver_confidence TEXT,
      fault_category TEXT,
      date TEXT,
      time TEXT,
      route_from TEXT,
      route_to TEXT,
      lat REAL,
      lon REAL,
      auto_remedies_json TEXT,
      auto_spares_json TEXT,
      photo_data_url TEXT,
      photo_shot_type TEXT,
      photo_view_angle TEXT,
      photo_evidence TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS incident_faults (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      incident_id INTEGER NOT NULL,
      fault_type TEXT NOT NULL,
      features_json TEXT,
      FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS incident_photos (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      incident_id INTEGER NOT NULL,
      data_url TEXT NOT NULL,
      shot_type TEXT,
      view_angle TEXT,
      evidence TEXT,
      FOREIGN KEY(incident_id) REFERENCES incidents(id) ON DELETE CASCADE
    );
  `);

  const upsertUser = db.prepare(`
    INSERT INTO users (username, password_hash, role)
    VALUES (@username, @password_hash, @role)
    ON CONFLICT(username) DO UPDATE SET
      password_hash = excluded.password_hash,
      role = excluded.role
  `);

  upsertUser.run({
    username: "user001",
    password_hash: bcrypt.hashSync("User@123", 10),
    role: "user"
  });
  upsertUser.run({
    username: "admin001",
    password_hash: bcrypt.hashSync("Admin@123", 10),
    role: "admin"
  });

  const routeCount = db.prepare("SELECT COUNT(*) AS c FROM routes").get().c;
  if (!routeCount) {
    const insRoute = db.prepare("INSERT INTO routes (from_location, to_location) VALUES (?, ?)");
    insRoute.run("Delhi Cantonment", "Ambala");
    insRoute.run("Ambala", "Pathankot");
    insRoute.run("Jaipur", "Jodhpur");
    insRoute.run("Pune", "Ahmednagar");
  }

  const serviceCount = db.prepare("SELECT COUNT(*) AS c FROM services").get().c;
  if (!serviceCount) {
    const insSvc = db.prepare(`
      INSERT INTO services (type, name, poc_name, phone, contact, address, lat, lon)
      VALUES (@type, @name, @poc_name, @phone, @contact, @address, @lat, @lon)
    `);
    [
      { type: "army_det", name: "Army Detachment Alpha", poc_name: "Duty Officer A", phone: "9001001001", contact: "9001001001", address: "Delhi Cantt Sector A", lat: 28.5902, lon: 77.1339 },
      { type: "military_recovery", name: "Military Recovery Unit Bravo", poc_name: "Recovery Officer B", phone: "9001001002", contact: "9001001002", address: "Meerut Bypass Node", lat: 28.9845, lon: 77.7064 },
      { type: "civil_repair", name: "Shakti Heavy Repairs", poc_name: "Service Manager", phone: "9001001003", contact: "9001001003", address: "NH44 Murthal", lat: 28.9346, lon: 77.0912 },
      { type: "civil_recovery", name: "Northline Recovery Services", poc_name: "Dispatch Lead", phone: "9001001004", contact: "9001001004", address: "Panipat Industrial Belt", lat: 29.3909, lon: 76.9635 }
    ].forEach((s) => insSvc.run(s));
  }

  const faultCount = db.prepare("SELECT COUNT(*) AS c FROM faults").get().c;
  if (!faultCount) {
    const insFault = db.prepare("INSERT INTO faults (name, remedy) VALUES (?, ?)");
    const insSpare = db.prepare("INSERT INTO fault_spares (fault_id, spare_name) VALUES (?, ?)");
    const defaults = {
      "Engine Overheating": {
        remedy: "Stop vehicle in safe zone, cool engine, check coolant circulation and radiator blockage.",
        spares: ["Coolant Hose", "Radiator Cap", "Thermostat Valve"]
      },
      "Brake Pressure Failure": {
        remedy: "Inspect brake fluid line pressure and master cylinder seals before moving.",
        spares: ["Brake Fluid", "Master Cylinder Kit", "Hydraulic Seal Set"]
      },
      "Track / Suspension Damage": {
        remedy: "Stabilize platform and inspect bogie wheels, track pins, and torsion assemblies.",
        spares: ["Track Pin Set", "Road Wheel Bearing", "Suspension Bush Kit"]
      },
      "Electrical Power Loss": {
        remedy: "Check battery bus, alternator output, fuse line, and cable continuity.",
        spares: ["Heavy Fuse Set", "Battery Terminal Kit", "Alternator Belt"]
      }
    };
    Object.entries(defaults).forEach(([name, info]) => {
      const row = insFault.run(name, info.remedy);
      info.spares.forEach((s) => insSpare.run(row.lastInsertRowid, s));
    });
  }
}

function getDbPayload() {
  const routes = db.prepare("SELECT from_location, to_location FROM routes ORDER BY id ASC").all()
    .map((r) => ({ from: r.from_location, to: r.to_location }));

  const services = db.prepare(`
    SELECT type, name, poc_name, phone, contact, address, lat, lon
    FROM services
    ORDER BY id ASC
  `).all().map((s) => ({
    type: s.type,
    name: s.name,
    pocName: s.poc_name || "",
    phone: s.phone || s.contact || "",
    contact: s.contact || s.phone || "",
    address: s.address,
    lat: s.lat,
    lon: s.lon
  }));

  const faultRows = db.prepare("SELECT id, name, remedy FROM faults ORDER BY id ASC").all();
  const spareRows = db.prepare("SELECT fault_id, spare_name FROM fault_spares ORDER BY id ASC").all();
  const sparesByFault = {};
  spareRows.forEach((row) => {
    if (!sparesByFault[row.fault_id]) sparesByFault[row.fault_id] = [];
    sparesByFault[row.fault_id].push(row.spare_name);
  });
  const faultCatalog = {};
  faultRows.forEach((f) => {
    faultCatalog[f.name] = {
      remedy: f.remedy,
      spares: sparesByFault[f.id] || []
    };
  });

  const incidentRows = db.prepare("SELECT * FROM incidents ORDER BY id DESC").all();
  const incidentFaultRows = db.prepare("SELECT incident_id, fault_type, features_json FROM incident_faults ORDER BY id ASC").all();
  const incidentPhotoRows = db.prepare("SELECT incident_id, data_url, shot_type, view_angle, evidence FROM incident_photos ORDER BY id ASC").all();

  const faultsByIncident = {};
  incidentFaultRows.forEach((r) => {
    if (!faultsByIncident[r.incident_id]) faultsByIncident[r.incident_id] = [];
    faultsByIncident[r.incident_id].push({
      faultType: r.fault_type,
      features: toArray(parseJson(r.features_json, []), [])
    });
  });

  const photosByIncident = {};
  incidentPhotoRows.forEach((r) => {
    if (!photosByIncident[r.incident_id]) photosByIncident[r.incident_id] = [];
    photosByIncident[r.incident_id].push({
      dataUrl: r.data_url,
      photoUrl: r.data_url,
      shotType: r.shot_type || "",
      viewAngle: r.view_angle || "",
      evidence: r.evidence || ""
    });
  });

  const incidents = incidentRows.map((row) => {
    const faultRowsForIncident = faultsByIncident[row.id] || [];
    const faultTypes = faultRowsForIncident.map((f) => f.faultType).filter(Boolean);
    const features = [...new Set(faultRowsForIncident.flatMap((f) => toArray(f.features, [])))];
    const photos = photosByIncident[row.id] || [];

    return {
      id: row.id,
      user: row.user_name,
      vehNo: row.veh_no,
      vehType: row.veh_type,
      odometerKm: row.odometer_km,
      loadCondition: row.load_condition,
      severityLevel: row.severity_level,
      roadType: row.road_type,
      speedBeforeIssue: row.speed_before_issue,
      driverConfidence: row.driver_confidence,
      faultCategory: row.fault_category,
      date: row.date,
      time: row.time,
      faultType: faultTypes[0] || "",
      faultTypes,
      features,
      faultRows: faultRowsForIncident,
      autoRemedies: toArray(parseJson(row.auto_remedies_json, []), []),
      autoSpares: toArray(parseJson(row.auto_spares_json, []), []),
      photos,
      photoDataUrl: row.photo_data_url || (photos[0] ? photos[0].dataUrl : ""),
      photoShotType: row.photo_shot_type || (photos[0] ? photos[0].shotType : null),
      photoViewAngle: row.photo_view_angle || (photos[0] ? photos[0].viewAngle : null),
      photoEvidence: row.photo_evidence || (photos[0] ? photos[0].evidence : null),
      routeFrom: row.route_from,
      routeTo: row.route_to,
      lat: row.lat,
      lon: row.lon
    };
  });

  return { routes, services, faultCatalog, incidents };
}

const insertIncident = db.transaction((item) => {
  const insIncident = db.prepare(`
    INSERT INTO incidents (
      id, user_name, veh_no, veh_type, odometer_km, load_condition, severity_level, road_type,
      speed_before_issue, driver_confidence, fault_category, date, time, route_from, route_to,
      lat, lon, auto_remedies_json, auto_spares_json, photo_data_url, photo_shot_type,
      photo_view_angle, photo_evidence
    ) VALUES (
      @id, @user_name, @veh_no, @veh_type, @odometer_km, @load_condition, @severity_level, @road_type,
      @speed_before_issue, @driver_confidence, @fault_category, @date, @time, @route_from, @route_to,
      @lat, @lon, @auto_remedies_json, @auto_spares_json, @photo_data_url, @photo_shot_type,
      @photo_view_angle, @photo_evidence
    )
  `);
  const insIncidentFault = db.prepare("INSERT INTO incident_faults (incident_id, fault_type, features_json) VALUES (?, ?, ?)");
  const insIncidentPhoto = db.prepare("INSERT INTO incident_photos (incident_id, data_url, shot_type, view_angle, evidence) VALUES (?, ?, ?, ?, ?)");

  insIncident.run({
    id: item.id,
    user_name: item.user,
    veh_no: item.vehNo,
    veh_type: item.vehType,
    odometer_km: item.odometerKm ?? null,
    load_condition: item.loadCondition || null,
    severity_level: item.severityLevel || null,
    road_type: item.roadType || null,
    speed_before_issue: item.speedBeforeIssue || null,
    driver_confidence: item.driverConfidence || null,
    fault_category: item.faultCategory || null,
    date: item.date || null,
    time: item.time || null,
    route_from: item.routeFrom || null,
    route_to: item.routeTo || null,
    lat: item.lat ?? null,
    lon: item.lon ?? null,
    auto_remedies_json: JSON.stringify(toArray(item.autoRemedies, [])),
    auto_spares_json: JSON.stringify(toArray(item.autoSpares, [])),
    photo_data_url: item.photoDataUrl || null,
    photo_shot_type: item.photoShotType || null,
    photo_view_angle: item.photoViewAngle || null,
    photo_evidence: item.photoEvidence || null
  });

  toArray(item.faultRows, []).forEach((fr) => {
    if (!fr || !fr.faultType) return;
    insIncidentFault.run(item.id, String(fr.faultType), JSON.stringify(toArray(fr.features, [])));
  });

  toArray(item.photos, []).forEach((p) => {
    if (!p || !p.photoUrl) return;
    insIncidentPhoto.run(item.id, String(p.photoUrl), p.shotType || null, p.viewAngle || null, p.evidence || null);
  });
});

const replaceDbFromPayload = db.transaction((payload) => {
  const routes = toArray(payload.routes, []);
  const services = toArray(payload.services, []);
  const faultCatalog = payload.faultCatalog && typeof payload.faultCatalog === "object" ? payload.faultCatalog : {};
  const incidents = toArray(payload.incidents, []);

  db.exec(`
    DELETE FROM incident_photos;
    DELETE FROM incident_faults;
    DELETE FROM incidents;
    DELETE FROM fault_spares;
    DELETE FROM faults;
    DELETE FROM services;
    DELETE FROM routes;
  `);

  const insRoute = db.prepare("INSERT INTO routes (from_location, to_location) VALUES (?, ?)");
  routes.forEach((r) => {
    const from = cleanText(r?.from, 120);
    const to = cleanText(r?.to, 120);
    if (from && to) insRoute.run(from, to);
  });

  const insSvc = db.prepare(`
    INSERT INTO services (type, name, poc_name, phone, contact, address, lat, lon)
    VALUES (@type, @name, @poc_name, @phone, @contact, @address, @lat, @lon)
  `);
  services.forEach((s) => {
    const lat = asNullableNumber(s?.lat);
    const lon = asNullableNumber(s?.lon);
    const name = cleanText(s?.name, 140);
    const address = cleanText(s?.address, 220);
    if (!name || !address || lat === null || lon === null) return;
    insSvc.run({
      type: cleanText(s?.type, 50) || "civil_repair",
      name,
      poc_name: cleanText(s?.pocName, 120),
      phone: cleanText(s?.phone || s?.contact, 40),
      contact: cleanText(s?.contact || s?.phone, 40),
      address,
      lat,
      lon
    });
  });

  const insFault = db.prepare("INSERT INTO faults (name, remedy) VALUES (?, ?)");
  const insSpare = db.prepare("INSERT INTO fault_spares (fault_id, spare_name) VALUES (?, ?)");
  Object.entries(faultCatalog).forEach(([name, info]) => {
    const faultName = cleanText(name, 150);
    const remedy = cleanText(info?.remedy, 2000);
    if (!faultName || !remedy) return;
    const row = insFault.run(faultName, remedy);
    normalizeStringArray(info?.spares, 120, 200).forEach((sp) => {
      insSpare.run(row.lastInsertRowid, sp);
    });
  });

  const insIncident = db.prepare(`
    INSERT INTO incidents (
      id, user_name, veh_no, veh_type, odometer_km, load_condition, severity_level, road_type,
      speed_before_issue, driver_confidence, fault_category, date, time, route_from, route_to,
      lat, lon, auto_remedies_json, auto_spares_json, photo_data_url, photo_shot_type,
      photo_view_angle, photo_evidence
    ) VALUES (
      @id, @user_name, @veh_no, @veh_type, @odometer_km, @load_condition, @severity_level, @road_type,
      @speed_before_issue, @driver_confidence, @fault_category, @date, @time, @route_from, @route_to,
      @lat, @lon, @auto_remedies_json, @auto_spares_json, @photo_data_url, @photo_shot_type,
      @photo_view_angle, @photo_evidence
    )
  `);
  const insIncidentFault = db.prepare("INSERT INTO incident_faults (incident_id, fault_type, features_json) VALUES (?, ?, ?)");
  const insIncidentPhoto = db.prepare("INSERT INTO incident_photos (incident_id, data_url, shot_type, view_angle, evidence) VALUES (?, ?, ?, ?, ?)");

  incidents.forEach((item) => {
    const id = Number(item?.id) || Date.now() + Math.floor(Math.random() * 1000);
    const userName = cleanText(item?.user, 60);
    const vehNo = cleanText(item?.vehNo, 60);
    const vehType = cleanText(item?.vehType, 80);
    if (!userName || !vehNo || !vehType) return;

    const faultRows = toArray(item?.faultRows, []).length
      ? toArray(item.faultRows, []).map((fr) => ({
        faultType: cleanText(fr?.faultType, 120),
        features: normalizeStringArray(fr?.features, 40, 140)
      })).filter((fr) => fr.faultType)
      : normalizeStringArray(item?.faultTypes, 20, 120).map((ft) => ({
        faultType: ft,
        features: normalizeStringArray(item?.features, 40, 140)
      }));

    const photos = toArray(item?.photos, []).map((p) => ({
      photoUrl: cleanText(p?.photoUrl || p?.dataUrl, 4000),
      shotType: cleanText(p?.shotType, 80),
      viewAngle: cleanText(p?.viewAngle, 80),
      evidence: cleanText(p?.evidence, 40)
    })).filter((p) => p.photoUrl);

    insIncident.run({
      id,
      user_name: userName,
      veh_no: vehNo,
      veh_type: vehType,
      odometer_km: asNullableNumber(item?.odometerKm),
      load_condition: cleanText(item?.loadCondition, 80) || null,
      severity_level: cleanText(item?.severityLevel, 80) || null,
      road_type: cleanText(item?.roadType, 80) || null,
      speed_before_issue: cleanText(item?.speedBeforeIssue, 50) || null,
      driver_confidence: cleanText(item?.driverConfidence, 50) || null,
      fault_category: cleanText(item?.faultCategory, 120) || null,
      date: cleanText(item?.date, 20) || null,
      time: cleanText(item?.time, 20) || null,
      route_from: cleanText(item?.routeFrom, 120) || null,
      route_to: cleanText(item?.routeTo, 120) || null,
      lat: asNullableNumber(item?.lat),
      lon: asNullableNumber(item?.lon),
      auto_remedies_json: JSON.stringify(normalizeStringArray(item?.autoRemedies, 50, 400)),
      auto_spares_json: JSON.stringify(normalizeStringArray(item?.autoSpares, 100, 200)),
      photo_data_url: cleanText(item?.photoDataUrl || photos[0]?.photoUrl, 4000) || null,
      photo_shot_type: cleanText(item?.photoShotType || photos[0]?.shotType, 80) || null,
      photo_view_angle: cleanText(item?.photoViewAngle || photos[0]?.viewAngle, 80) || null,
      photo_evidence: cleanText(item?.photoEvidence || photos[0]?.evidence, 40) || null
    });

    faultRows.forEach((fr) => {
      insIncidentFault.run(id, fr.faultType, JSON.stringify(fr.features));
    });
    photos.forEach((p) => {
      insIncidentPhoto.run(id, p.photoUrl, p.shotType || null, p.viewAngle || null, p.evidence || null);
    });
  });
});

function requireAuth(req, res, next) {
  const raw = req.headers.authorization || "";
  const token = raw.startsWith("Bearer ") ? raw.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Missing token" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
}

app.post("/api/auth/login", loginLimiter, (req, res) => {
  const username = cleanText(req.body?.username, 60);
  const password = cleanText(req.body?.password, 200);
  const requestedRole = cleanText(req.body?.role, 20);
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password are required" });
  }

  const row = db.prepare("SELECT username, password_hash, role FROM users WHERE username = ?").get(username);
  if (!row || !bcrypt.compareSync(password, row.password_hash)) {
    return res.status(401).json({ error: "Invalid credentials" });
  }
  if (requestedRole && row.role !== requestedRole) {
    return res.status(403).json({ error: "Role mismatch" });
  }

  const token = jwt.sign({ username: row.username, role: row.role }, JWT_SECRET, { expiresIn: "12h" });
  res.json({ token, username: row.username, role: row.role });
});

app.get("/api/db", requireAuth, (_req, res) => {
  res.json(getDbPayload());
});

app.post("/api/db", requireAuth, requireAdmin, (req, res) => {
  const chk = validateDbPayload(req.body);
  if (!chk.ok) return res.status(400).json({ error: chk.error });
  replaceDbFromPayload(req.body || {});
  res.json({ ok: true });
});

app.post("/api/incidents", requireAuth, async (req, res) => {
  const check = validateIncidentPayload(req.body, req.user.username);
  if (!check.ok) return res.status(400).json({ error: check.error });
  const incident = check.incident;

  try {
    const uploadedPhotos = await uploadIncidentPhotos(incident);
    incident.photos = uploadedPhotos;
    incident.photoDataUrl = uploadedPhotos[0]?.photoUrl || "";
    incident.photoShotType = uploadedPhotos[0]?.shotType || null;
    incident.photoViewAngle = uploadedPhotos[0]?.viewAngle || null;
    incident.photoEvidence = uploadedPhotos[0]?.evidence || null;

    const exists = db.prepare("SELECT id FROM incidents WHERE id = ?").get(incident.id);
    if (exists) {
      incident.id = Date.now() + Math.floor(Math.random() * 1000);
    }
    insertIncident(incident);
    res.json({ ok: true, id: incident.id, photoCount: uploadedPhotos.length });
  } catch (err) {
    res.status(500).json({ error: err?.message || "Incident save failed" });
  }
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, now: new Date().toISOString() });
});

initDb();

if (JWT_SECRET === "cmrg-dev-secret") {
  console.warn("Warning: JWT_SECRET is using default dev value. Set a strong JWT_SECRET in production.");
}

app.listen(PORT, () => {
  console.log(`CMRG server running on http://localhost:${PORT}`);
});
