    const DB_KEY = "cmrg_db";
    const admin = sessionStorage.getItem("cmrg_admin");
    const token = sessionStorage.getItem("cmrg_token");
    const csrfToken = sessionStorage.getItem("cmrg_csrf");
    const dataKeyB64 = sessionStorage.getItem("cmrg_data_key");
    const role = sessionStorage.getItem("cmrg_role") || "admin";
    const isAdmin = role === "admin";
    if (!admin) {
      window.location.href = "index.html";
    }
    if (!token || !csrfToken || !dataKeyB64) {
      sessionStorage.removeItem("cmrg_admin");
      sessionStorage.removeItem("cmrg_role");
      sessionStorage.removeItem("cmrg_csrf");
      sessionStorage.removeItem("cmrg_data_key");
      window.location.href = "index.html";
    }
    document.getElementById("adminName").textContent = admin;
    document.getElementById("operatorRole").textContent = role;
    document.getElementById("logoutAdminBtn").addEventListener("click", () => {
      sessionStorage.removeItem("cmrg_admin");
      sessionStorage.removeItem("cmrg_token");
      sessionStorage.removeItem("cmrg_role");
      sessionStorage.removeItem("cmrg_csrf");
      sessionStorage.removeItem("cmrg_data_key");
      window.location.href = "index.html";
    });

    const defaultDB = {
      routes: [],
      services: [],
      faultCatalog: {},
      incidents: [],
      speedLogs: []
    };

    function loadDB() {
      const raw = localStorage.getItem(DB_KEY);
      if (!raw) {
        localStorage.setItem(DB_KEY, JSON.stringify(defaultDB));
        return JSON.parse(JSON.stringify(defaultDB));
      }
      try {
        const parsed = JSON.parse(raw);
        return {
          routes: parsed.routes || [],
          services: parsed.services || [],
          faultCatalog: parsed.faultCatalog || {},
          incidents: parsed.incidents || [],
          speedLogs: Array.isArray(parsed.speedLogs) ? parsed.speedLogs : []
        };
      } catch {
        localStorage.setItem(DB_KEY, JSON.stringify(defaultDB));
        return JSON.parse(JSON.stringify(defaultDB));
      }
    }

    let db = loadDB();
    const q = (id) => document.getElementById(id);
    const setMsg = (id, txt, ok = true) => {
      const el = q(id);
      el.textContent = txt;
      el.className = "msg " + (ok ? "ok" : "err");
    };

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder();
    let cryptoKeyPromise;

    function bytesToBase64(bytes) {
      let binary = "";
      bytes.forEach((b) => { binary += String.fromCharCode(b); });
      return btoa(binary);
    }

    function base64ToBytes(base64) {
      const binary = atob(base64);
      return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    }

    async function getSessionCryptoKey() {
      if (!cryptoKeyPromise) {
        cryptoKeyPromise = crypto.subtle.importKey("raw", base64ToBytes(dataKeyB64), "AES-GCM", false, ["encrypt", "decrypt"]);
      }
      return cryptoKeyPromise;
    }

    async function encryptCoordinate(value) {
      if (value === null || value === undefined || value === "") return null;
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await getSessionCryptoKey();
      const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, textEncoder.encode(String(value))));
      return {
        alg: "aes-256-gcm",
        iv: bytesToBase64(iv),
        tag: bytesToBase64(encrypted.slice(encrypted.length - 16)),
        data: bytesToBase64(encrypted.slice(0, encrypted.length - 16))
      };
    }

    async function decryptCoordinate(value) {
      if (value === null || value === undefined || value === "") return null;
      if (typeof value !== "object" || value.alg !== "aes-256-gcm") return Number(value);
      const key = await getSessionCryptoKey();
      const iv = base64ToBytes(value.iv);
      const tag = base64ToBytes(value.tag);
      const data = base64ToBytes(value.data);
      const payload = new Uint8Array(data.length + tag.length);
      payload.set(data, 0);
      payload.set(tag, data.length);
      const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, payload);
      return Number(textDecoder.decode(decrypted));
    }

    async function encryptDbCoordinates(payload) {
      return {
        ...payload,
        services: await Promise.all((payload.services || []).map(async (service) => ({
          ...service,
          lat: await encryptCoordinate(service.lat),
          lon: await encryptCoordinate(service.lon)
        }))),
        incidents: await Promise.all((payload.incidents || []).map(async (incident) => ({
          ...incident,
          lat: incident.lat === null || incident.lat === undefined ? null : await encryptCoordinate(incident.lat),
          lon: incident.lon === null || incident.lon === undefined ? null : await encryptCoordinate(incident.lon)
        })))
      };
    }

    async function decryptDbCoordinates(payload) {
      return {
        ...payload,
        services: await Promise.all((payload.services || []).map(async (service) => ({
          ...service,
          lat: await decryptCoordinate(service.lat),
          lon: await decryptCoordinate(service.lon)
        }))),
        incidents: await Promise.all((payload.incidents || []).map(async (incident) => ({
          ...incident,
          lat: incident.lat === null || incident.lat === undefined ? null : await decryptCoordinate(incident.lat),
          lon: incident.lon === null || incident.lon === undefined ? null : await decryptCoordinate(incident.lon)
        })))
      };
    }

    async function apiFetch(url, options = {}) {
      const method = (options.method || "GET").toUpperCase();
      const headers = {
        ...(options.headers || {}),
        Authorization: `Bearer ${token}`
      };
      if (method !== "GET") {
        headers["X-CSRF-Token"] = csrfToken;
      }
      return fetch(url, { ...options, headers });
    }

    const userActionButtons = ["createUserBtn", "updateUserBtn", "deleteUserBtn", "refreshUsersBtn"];
    if (!isAdmin) {
      setMsg("usersMsg", "Only admin can manage users.", false);
      userActionButtons.forEach((id) => {
        q(id).disabled = true;
      });
      ["newUsername", "newUserPassword", "newUserRole"].forEach((id) => {
        q(id).disabled = true;
      });
    }

    async function saveDB() {
      localStorage.setItem(DB_KEY, JSON.stringify(db));
      const encryptedDb = await encryptDbCoordinates(db);
      apiFetch("/api/db", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(encryptedDb)
      }).catch(() => {});
    }

    async function refreshFromServer() {
      const res = await apiFetch("/api/db");
      if (!res.ok) throw new Error("Unable to fetch server database");
      db = await decryptDbCoordinates(await res.json());
      if (!Array.isArray(db.speedLogs)) db.speedLogs = [];
      localStorage.setItem(DB_KEY, JSON.stringify(db));
    }

    function readUserForm() {
      return {
        username: q("newUsername").value.trim(),
        password: q("newUserPassword").value,
        role: q("newUserRole").value
      };
    }

    function renderUsers(users) {
      q("usersTable").innerHTML = users.map((u) => {
        const created = String(u.created_at || "").replace("T", " ").replace("Z", "");
        return `<tr><td>${u.username}</td><td>${u.role}</td><td>${created}</td></tr>`;
      }).join("");
    }

    async function refreshUsers() {
      if (!isAdmin) return;
      const res = await apiFetch("/api/users");
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Unable to load users");
      renderUsers(Array.isArray(data.users) ? data.users : []);
      setMsg("usersMsg", `Users loaded: ${(data.users || []).length}`, true);
    }

    async function saveFaultCatalogEntry(entry) {
      const res = await apiFetch("/api/faults", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(entry)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Could not save fault");
      await refreshFromServer();
    }

    async function deleteFaultCatalogEntry(name) {
      const res = await apiFetch(`/api/faults/${encodeURIComponent(name)}`, {
        method: "DELETE"
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Could not delete fault");
      await refreshFromServer();
    }

    async function createUser() {
      if (!isAdmin) return;
      const form = readUserForm();
      if (!form.username || !form.password || !form.role) {
        setMsg("usersMsg", "Username, password and role are required.", false);
        return;
      }
      const res = await apiFetch("/api/users", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(form)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Create user failed");
      q("newUserPassword").value = "";
      setMsg("usersMsg", "User created.", true);
      await refreshUsers();
    }

    async function updateUser() {
      if (!isAdmin) return;
      const form = readUserForm();
      if (!form.username) {
        setMsg("usersMsg", "Username is required to update.", false);
        return;
      }
      const patch = {};
      if (form.password) patch.password = form.password;
      if (form.role) patch.role = form.role;
      if (!Object.keys(patch).length) {
        setMsg("usersMsg", "Provide password and/or role to update.", false);
        return;
      }

      const res = await apiFetch(`/api/users/${encodeURIComponent(form.username)}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(patch)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Update user failed");
      q("newUserPassword").value = "";
      setMsg("usersMsg", "User updated.", true);
      await refreshUsers();
    }

    async function deleteUser() {
      if (!isAdmin) return;
      const username = q("newUsername").value.trim();
      if (!username) {
        setMsg("usersMsg", "Username is required to delete.", false);
        return;
      }
      const res = await apiFetch(`/api/users/${encodeURIComponent(username)}`, {
        method: "DELETE"
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Delete user failed");
      q("newUserPassword").value = "";
      setMsg("usersMsg", "User deleted.", true);
      await refreshUsers();
    }

    function renderRoutes() {
      q("routeTable").innerHTML = db.routes.map((r, i) =>
        `<tr><td><input type="checkbox" data-idx="${i}" class="route-check"></td><td>${r.from}</td><td>${r.to}</td></tr>`
      ).join("");
    }

    function renderServices() {
      q("serviceTable").innerHTML = db.services.map((s, i) =>
        `<tr><td><input type="checkbox" data-idx="${i}" class="svc-check"></td><td>${s.type}</td><td>${s.name}</td><td>${s.contact}</td><td>${s.lat}, ${s.lon}</td></tr>`
      ).join("");

      const invalidRows = [];
      let validCount = 0;
      db.services.forEach((s, i) => {
        const lat = Number(s?.lat);
        const lon = Number(s?.lon);
        const issues = [];
        if (Number.isNaN(lat)) issues.push("Latitude is not numeric");
        if (Number.isNaN(lon)) issues.push("Longitude is not numeric");
        if (!Number.isNaN(lat) && (lat < -90 || lat > 90)) issues.push("Latitude out of range (-90 to 90)");
        if (!Number.isNaN(lon) && (lon < -180 || lon > 180)) issues.push("Longitude out of range (-180 to 180)");
        if (!issues.length) {
          validCount += 1;
          return;
        }
        invalidRows.push({
          index: i + 1,
          name: s?.name || "(Unnamed service)",
          type: s?.type || "(No type)",
          lat: s?.lat,
          lon: s?.lon,
          issues
        });
      });

      if (!db.services.length) {
        q("serviceValidation").innerHTML = "";
        return;
      }

      if (!invalidRows.length) {
        q("serviceValidation").innerHTML = `Service coordinate validation: ${validCount}/${db.services.length} entries valid for map plotting.`;
        return;
      }

      q("serviceValidation").innerHTML = `Service coordinate validation: ${validCount}/${db.services.length} entries valid. ${invalidRows.length} invalid row(s) will not map.<br/>` +
        invalidRows.map((r) =>
          `Row ${r.index} (${r.type}) ${r.name} - Lat/Lon: ${r.lat}, ${r.lon} - ${r.issues.join("; ")}`
        ).join("<br/>");
    }

    function renderFaults() {
      const rows = Object.entries(db.faultCatalog).map(([name, info]) =>
        `<tr><td>${name}</td><td>${info.remedy || ""}</td><td>${(info.spares || []).join(", ")}</td></tr>`
      ).join("");
      q("faultTable").innerHTML = rows;
    }

    function renderIncidents() {
      const rows = db.incidents.flatMap((x) => {
        const faults = Array.isArray(x.faultTypes) && x.faultTypes.length ? x.faultTypes : [x.faultType || ""];
        return faults.map((fault) =>
          `<tr><td>${x.vehNo || ""}</td><td>${x.vehType || ""}</td><td>${fault}</td><td>${x.date || ""} ${x.time || ""}</td><td>${x.routeFrom || ""} -> ${x.routeTo || ""}</td><td>${x.user || ""}</td></tr>`
        );
      });
      q("incidentTable").innerHTML = rows.join("");
      setMsg("incidentMsg", `Total incidents: ${db.incidents.length} | Total fault rows: ${rows.length}`, true);
      renderFaultCharts();
    }

    function formatDateOnly(value) {
      if (!value) return "";
      const d = new Date(value);
      return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleDateString();
    }

    function formatTimeOnly(value) {
      if (!value) return "";
      const d = new Date(value);
      return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleTimeString();
    }

    function speedLogKey(log) {
      return [
        log?.id ?? "",
        log?.userId || log?.user || "",
        log?.startAt || "",
        log?.stopAt || "",
        log?.averageSpeedKmh ?? log?.averageSpeed ?? "",
        log?.above60Count ?? log?.over60Count ?? ""
      ].join("|");
    }

    function renderSpeedLogsAdmin() {
      const logs = Array.isArray(db.speedLogs) ? db.speedLogs : [];
      const rows = [...logs]
        .sort((a, b) => new Date(b.startAt || 0) - new Date(a.startAt || 0))
        .map((log) => {
          const startAt = log.startAt || "";
          const stopAt = log.stopAt || "";
          const avg = Number(log.averageSpeedKmh ?? log.averageSpeed ?? 0);
          const above60 = Number(log.above60Count ?? log.over60Count ?? 0);
          const rowKey = speedLogKey(log)
            .replaceAll("&", "&amp;")
            .replaceAll('"', "&quot;")
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;");
          return `<tr>
            <td><input type="checkbox" class="speedlog-check" data-key="${rowKey}"></td>
            <td>${log.userId || log.user || ""}</td>
            <td>${formatDateOnly(log.date || startAt)}</td>
            <td>${formatTimeOnly(startAt)}</td>
            <td>${formatTimeOnly(stopAt)}</td>
            <td>${Number.isFinite(avg) ? avg.toFixed(2) : "0.00"}</td>
            <td>${Number.isFinite(above60) ? above60 : 0}</td>
          </tr>`;
        });

      q("speedLogsTable").innerHTML = rows.length
        ? rows.join("")
        : `<tr><td colspan="7">No speed logs available yet.</td></tr>`;
      setMsg("speedLogsMsg", `Total speed sessions: ${logs.length}`, true);
    }

    async function refreshSpeedLogsOnlyFromServer() {
      const res = await apiFetch("/api/db");
      if (!res.ok) throw new Error("Unable to fetch speed logs");
      const serverDb = await decryptDbCoordinates(await res.json());
      db.speedLogs = Array.isArray(serverDb.speedLogs) ? serverDb.speedLogs : [];
      localStorage.setItem(DB_KEY, JSON.stringify({ ...db, speedLogs: db.speedLogs }));
    }

    function countBy(getKey) {
      const counts = {};
      db.incidents.forEach((item) => {
        const key = getKey(item);
        if (!key) return;
        counts[key] = (counts[key] || 0) + 1;
      });
      return counts;
    }

    function drawPieChart(canvasId, legendId, counts, emptyText) {
      const canvas = q(canvasId);
      const legend = q(legendId);
      const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
      const total = entries.reduce((sum, [, val]) => sum + val, 0);
      const colors = [
        "#5aa8ff", "#ff8a8a", "#8fc874", "#ffd36a", "#c8a6ff",
        "#79d9d3", "#ffb56b", "#b6d97a", "#e0a7c9", "#8ec7c1"
      ];

      const rect = canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      canvas.width = Math.max(240, Math.floor(rect.width * dpr));
      canvas.height = Math.floor(260 * dpr);
      const ctx = canvas.getContext("2d");
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.scale(dpr, dpr);

      const w = canvas.width / dpr;
      const h = canvas.height / dpr;

      if (!total) {
        ctx.fillStyle = "#efe8d7";
        ctx.font = "14px Segoe UI";
        ctx.textAlign = "center";
        ctx.fillText(emptyText, w / 2, h / 2);
        legend.innerHTML = '<div class="legend-item">No data yet.</div>';
        return;
      }

      const cx = w / 2;
      const cy = h / 2;
      const r = Math.min(w, h) * 0.34;
      let start = -Math.PI / 2;
      legend.innerHTML = "";

      entries.forEach(([label, value], idx) => {
        const slice = (value / total) * Math.PI * 2;
        const color = colors[idx % colors.length];
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, r, start, start + slice);
        ctx.closePath();
        ctx.fillStyle = color;
        ctx.fill();
        ctx.lineWidth = 1;
        ctx.strokeStyle = "#1d241d";
        ctx.stroke();
        start += slice;

        const percent = ((value / total) * 100).toFixed(1);
        legend.innerHTML += `<div class="legend-item"><span class="swatch swatch-${idx % colors.length}"></span>${label}: ${value} (${percent}%)</div>`;
      });
    }

    function renderFaultCharts() {
      const byVehicleType = countBy((x) => x.vehType || "Unknown");
      const byRoute = countBy((x) => {
        if (!x.routeFrom || !x.routeTo) return "Unknown Route";
        return `${x.routeFrom} -> ${x.routeTo}`;
      });
      drawPieChart("vehicleFaultChart", "vehicleFaultLegend", byVehicleType, "No vehicle fault data.");
      drawPieChart("routeFaultChart", "routeFaultLegend", byRoute, "No route fault data.");
    }

    q("addRoute").addEventListener("click", () => {
      const from = q("routeFrom").value.trim();
      const to = q("routeTo").value.trim();
      if (!from || !to) return setMsg("routeMsg", "From and To are required.", false);
      db.routes.push({ from, to });
      saveDB();
      renderRoutes();
      q("routeFrom").value = "";
      q("routeTo").value = "";
      setMsg("routeMsg", "Route added.");
    });

    q("delRoute").addEventListener("click", () => {
      const selected = [...document.querySelectorAll(".route-check:checked")].map((x) => Number(x.dataset.idx));
      if (!selected.length) return setMsg("routeMsg", "No route selected.", false);
      db.routes = db.routes.filter((_, i) => !selected.includes(i));
      saveDB();
      renderRoutes();
      setMsg("routeMsg", "Selected routes deleted.");
    });

    q("addService").addEventListener("click", () => {
      const type = q("svcType").value;
      const name = q("svcName").value.trim();
      const contact = q("svcContact").value.trim();
      const address = q("svcAddress").value.trim();
      const lat = parseFloat(q("svcLat").value);
      const lon = parseFloat(q("svcLon").value);
      if (!name || !contact || !address || Number.isNaN(lat) || Number.isNaN(lon)) {
        return setMsg("serviceMsg", "All service fields are required with valid lat/lon.", false);
      }
      db.services.push({ type, name, contact, address, lat, lon });
      saveDB();
      renderServices();
      ["svcName", "svcContact", "svcAddress", "svcLat", "svcLon"].forEach((id) => q(id).value = "");
      setMsg("serviceMsg", "Service point added.");
    });

    q("delService").addEventListener("click", () => {
      const selected = [...document.querySelectorAll(".svc-check:checked")].map((x) => Number(x.dataset.idx));
      if (!selected.length) return setMsg("serviceMsg", "No service selected.", false);
      db.services = db.services.filter((_, i) => !selected.includes(i));
      saveDB();
      renderServices();
      setMsg("serviceMsg", "Selected services deleted.");
    });

    q("saveFault").addEventListener("click", async () => {
      const name = q("faultName").value.trim();
      const remedy = q("faultRemedy").value.trim();
      const spares = q("faultSpares").value.split(",").map((s) => s.trim()).filter(Boolean);
      if (!name || !remedy) return setMsg("faultMsg", "Fault name and remedy are required.", false);
      try {
        await saveFaultCatalogEntry({ name, remedy, spares });
        renderFaults();
        q("faultName").value = "";
        q("faultRemedy").value = "";
        q("faultSpares").value = "";
        setMsg("faultMsg", "Fault catalog updated.");
      } catch (err) {
        setMsg("faultMsg", err.message || "Could not save fault.", false);
      }
    });

    q("delFault").addEventListener("click", async () => {
      const name = q("faultName").value.trim();
      if (!name || !db.faultCatalog[name]) return setMsg("faultMsg", "Enter an existing fault name to delete.", false);
      try {
        await deleteFaultCatalogEntry(name);
        renderFaults();
        q("faultName").value = "";
        q("faultRemedy").value = "";
        q("faultSpares").value = "";
        setMsg("faultMsg", "Fault deleted.");
      } catch (err) {
        setMsg("faultMsg", err.message || "Could not delete fault.", false);
      }
    });

    q("refreshIncidents").addEventListener("click", async () => {
      try {
        await refreshFromServer();
        renderRoutes();
        renderServices();
        renderFaults();
        renderIncidents();
        renderSpeedLogsAdmin();
      } catch {
        setMsg("incidentMsg", "Could not refresh from server.", false);
      }
    });

    q("refreshSpeedLogsAdmin").addEventListener("click", async () => {
      try {
        await refreshSpeedLogsOnlyFromServer();
        renderSpeedLogsAdmin();
        setMsg("speedLogsMsg", "Speed logs refreshed from server.", true);
      } catch {
        db = loadDB();
        renderSpeedLogsAdmin();
        setMsg("speedLogsMsg", "Could not refresh from server. Showing local cached speed logs.", false);
      }
    });

    q("clearSelectedSpeedLogsAdmin").addEventListener("click", () => {
      const selectedKeys = new Set(
        [...document.querySelectorAll(".speedlog-check:checked")].map((x) => String(x.dataset.key || ""))
      );
      if (!selectedKeys.size) {
        setMsg("speedLogsMsg", "No speed logs selected.", false);
        return;
      }
      const before = Array.isArray(db.speedLogs) ? db.speedLogs.length : 0;
      db.speedLogs = (Array.isArray(db.speedLogs) ? db.speedLogs : []).filter((log) => !selectedKeys.has(speedLogKey(log)));
      saveDB();
      renderSpeedLogsAdmin();
      setMsg("speedLogsMsg", `Cleared ${before - db.speedLogs.length} selected speed log(s).`, true);
    });

    q("clearAllSpeedLogsAdmin").addEventListener("click", () => {
      const count = Array.isArray(db.speedLogs) ? db.speedLogs.length : 0;
      if (!count) {
        setMsg("speedLogsMsg", "No speed logs to clear.", false);
        return;
      }
      db.speedLogs = [];
      saveDB();
      renderSpeedLogsAdmin();
      setMsg("speedLogsMsg", `Cleared all ${count} speed log(s).`, true);
    });

    q("clearIncidents").addEventListener("click", () => {
      db.incidents = [];
      saveDB();
      renderIncidents();
      setMsg("incidentMsg", "All incidents cleared.");
    });

    q("refreshUsersBtn").addEventListener("click", async () => {
      try {
        await refreshUsers();
      } catch (err) {
        setMsg("usersMsg", err.message || "Could not refresh users.", false);
      }
    });

    q("createUserBtn").addEventListener("click", async () => {
      try {
        await createUser();
      } catch (err) {
        setMsg("usersMsg", err.message || "Could not create user.", false);
      }
    });

    q("updateUserBtn").addEventListener("click", async () => {
      try {
        await updateUser();
      } catch (err) {
        setMsg("usersMsg", err.message || "Could not update user.", false);
      }
    });

    q("deleteUserBtn").addEventListener("click", async () => {
      try {
        await deleteUser();
      } catch (err) {
        setMsg("usersMsg", err.message || "Could not delete user.", false);
      }
    });

    q("exportDb").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(db, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "cmrg-db-backup.json";
      a.click();
      URL.revokeObjectURL(url);
      setMsg("backupMsg", "Database exported.");
    });

    q("importDb").addEventListener("click", () => {
      const file = q("importDbFile").files?.[0];
      if (!file) return setMsg("backupMsg", "Choose a JSON file first.", false);
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const parsed = JSON.parse(String(reader.result || "{}"));
          db = {
            routes: parsed.routes || [],
            services: parsed.services || [],
            faultCatalog: parsed.faultCatalog || {},
            incidents: parsed.incidents || [],
            speedLogs: Array.isArray(parsed.speedLogs) ? parsed.speedLogs : []
          };
          saveDB();
          renderRoutes();
          renderServices();
          renderFaults();
          renderIncidents();
          renderSpeedLogsAdmin();
          setMsg("backupMsg", "Database imported.");
        } catch {
          setMsg("backupMsg", "Invalid JSON file.", false);
        }
      };
      reader.readAsText(file);
    });

    window.addEventListener("resize", renderFaultCharts);

    async function bootstrapAdminDb() {
      try {
        await refreshFromServer();
      } catch {
        setMsg("backupMsg", "Server fetch failed. Showing local cached data.", false);
      }
      renderRoutes();
      renderServices();
      renderFaults();
      renderIncidents();
      renderSpeedLogsAdmin();
      try {
        await refreshUsers();
      } catch {
        if (isAdmin) {
          setMsg("usersMsg", "Could not load users.", false);
        }
      }
    }

    bootstrapAdminDb();

    setInterval(async () => {
      try {
        await refreshSpeedLogsOnlyFromServer();
        renderSpeedLogsAdmin();
      } catch {
        // Keep current table if background refresh fails.
      }
    }, 5000);
