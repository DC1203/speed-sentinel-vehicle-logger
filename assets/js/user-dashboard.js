(function () {
  const loggedUser = sessionStorage.getItem("vsms_user");
  if (!loggedUser) {
    window.location.href = "index.html";
    return;
  }

  const token = sessionStorage.getItem("vsms_token") || "";
  const csrf = sessionStorage.getItem("vsms_csrf") || "";
  const DB_KEY = "vsms_speed_logs";
  let speedLogs = JSON.parse(localStorage.getItem(DB_KEY) || "[]");

  const state = {
    watchId: null,
    isRunning: false,
    startTime: null,
    samples: [],
    above60Count: 0,
    lastPoint: null
  };

  const q = (id) => document.getElementById(id);

  function apiFetch(url, options = {}) {
    return fetch(url, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        "X-CSRF-Token": csrf,
        ...(options.headers || {})
      }
    });
  }

  function saveLocalLogs() {
    localStorage.setItem(DB_KEY, JSON.stringify(speedLogs));
  }

  function openTab(name) {
    document.querySelectorAll(".tab-btn").forEach((btn) => btn.classList.toggle("active", btn.dataset.tab === name));
    document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.toggle("active", panel.id === name));
  }

  function tickClock() {
    const now = new Date();
    q("systemDate").textContent = now.toLocaleDateString();
    q("systemTime").textContent = now.toLocaleTimeString();
  }

  function formatDateOnly(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "-" : date.toLocaleDateString();
  }

  function formatTimeOnly(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "-" : date.toLocaleTimeString();
  }

  function haversineKm(a, b) {
    const toRad = (deg) => deg * Math.PI / 180;
    const earthKm = 6371;
    const dLat = toRad(b.lat - a.lat);
    const dLon = toRad(b.lon - a.lon);
    const lat1 = toRad(a.lat);
    const lat2 = toRad(b.lat);
    const h = Math.sin(dLat / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
    return 2 * earthKm * Math.asin(Math.sqrt(h));
  }

  function getSpeedBand(speedKmh) {
    if (!Number.isFinite(speedKmh) || speedKmh < 0) return { label: "Waiting for speed data", className: "idle" };
    if (speedKmh < 40) return { label: "Safe speed", className: "safe" };
    if (speedKmh <= 60) return { label: "Monitor speed", className: "warn" };
    return { label: "Over 60 km/h", className: "over" };
  }

  function updateSpeedometer(speedKmh, bandClassName = null) {
    const value = Number.isFinite(speedKmh) && speedKmh >= 0 ? Math.max(0, speedKmh) : 0;
    const clamped = Math.min(value, 150);
    const angle = -120 + (clamped / 150) * 240;
    const band = bandClassName || getSpeedBand(speedKmh).className;
    q("speedometerNeedle").style.transform = `translateX(-50%) rotate(${angle}deg)`;
    q("speedometerDigital").textContent = value.toFixed(1);
    q("speedometerGauge").className = `speedometer ${band}`;
  }

  function updateSpeedBadge(speedKmh) {
    const band = getSpeedBand(speedKmh);
    q("speedBandBadge").className = `speed-status ${band.className}`;
    q("speedBandBadge").textContent = band.label;
    updateSpeedometer(speedKmh, band.className);
  }

  function updateControls() {
    q("speedStartBtn").disabled = state.isRunning;
    q("speedStopBtn").disabled = !state.isRunning;
  }

  function resetLiveStats() {
    q("liveSpeedValue").textContent = "0.00 km/h";
    q("speedSampleCount").textContent = "0";
    q("speedHighCount").textContent = "0";
    q("speedSessionStart").textContent = "-";
    updateSpeedBadge(NaN);
  }

  function renderSpeedLogs() {
    const body = q("speedLogTableBody");
    const userLogs = speedLogs
      .filter((log) => String(log.userId || "") === String(loggedUser))
      .sort((a, b) => new Date(b.startAt) - new Date(a.startAt));

    if (!userLogs.length) {
      body.innerHTML = `<tr><td colspan="6">No speed logs yet for ${loggedUser}.</td></tr>`;
      return;
    }

    body.innerHTML = userLogs.map((log) => `
      <tr>
        <td>${log.userId || "-"}</td>
        <td>${formatDateOnly(log.startAt)}</td>
        <td>${formatTimeOnly(log.startAt)}</td>
        <td>${formatTimeOnly(log.stopAt)}</td>
        <td>${Number(log.averageSpeedKmh || 0).toFixed(2)}</td>
        <td>${Number(log.above60Count || 0)}</td>
      </tr>
    `).join("");
  }

  async function refreshSpeedLogs() {
    try {
      const res = await apiFetch("/api/db");
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Unable to load speed logs");
      speedLogs = Array.isArray(data.speedLogs) ? data.speedLogs : [];
      saveLocalLogs();
      q("speedLogMsg").textContent = `Speed logs refreshed for ${loggedUser}.`;
      q("speedSyncBadge").textContent = "Sync: online";
    } catch (err) {
      q("speedLogMsg").textContent = err.message || "Showing local cached speed logs.";
      q("speedSyncBadge").textContent = "Sync: local cache";
    }
    renderSpeedLogs();
  }

  async function saveSpeedLogToServer(speedLog) {
    const res = await apiFetch("/api/speed-logs", {
      method: "POST",
      body: JSON.stringify(speedLog)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Speed log sync failed");
  }

  function onPosition(pos) {
    const tracker = state;
    let speedKmh = Number.isFinite(pos.coords.speed) && pos.coords.speed >= 0 ? pos.coords.speed * 3.6 : NaN;
    const point = { lat: pos.coords.latitude, lon: pos.coords.longitude, at: pos.timestamp || Date.now() };

    if (!Number.isFinite(speedKmh) && tracker.lastPoint) {
      const dtMs = point.at - tracker.lastPoint.at;
      if (dtMs > 0) speedKmh = (haversineKm(tracker.lastPoint, point) * 3600000) / dtMs;
    }

    tracker.lastPoint = point;
    if (!Number.isFinite(speedKmh) || speedKmh < 0) return;

    tracker.samples.push(speedKmh);
    if (speedKmh > 60) tracker.above60Count += 1;
    q("liveSpeedValue").textContent = `${speedKmh.toFixed(2)} km/h`;
    q("speedSampleCount").textContent = String(tracker.samples.length);
    q("speedHighCount").textContent = String(tracker.above60Count);
    updateSpeedBadge(speedKmh);
  }

  function startSpeedTracking() {
    const msg = q("speedTrackMsg");
    if (!navigator.geolocation) {
      msg.textContent = "Geolocation is not available on this device.";
      return;
    }

    state.isRunning = true;
    state.startTime = new Date();
    state.samples = [];
    state.above60Count = 0;
    state.lastPoint = null;
    q("speedSessionStart").textContent = state.startTime.toLocaleString();
    q("speedLogMsg").textContent = "";
    q("speedSyncBadge").textContent = "Sync: recording";
    msg.textContent = "Speed detection started. Move the vehicle to collect speed samples.";
    updateControls();

    state.watchId = navigator.geolocation.watchPosition(
      onPosition,
      () => { msg.textContent = "Unable to read speed/location updates while tracking."; },
      { enableHighAccuracy: true, maximumAge: 0, timeout: 15000 }
    );
  }

  async function stopSpeedTracking() {
    const msg = q("speedTrackMsg");
    if (!state.isRunning) {
      msg.textContent = "Speed detection is not running.";
      return;
    }

    if (state.watchId !== null) navigator.geolocation.clearWatch(state.watchId);
    const stopAt = new Date();
    const average = state.samples.length
      ? state.samples.reduce((sum, value) => sum + value, 0) / state.samples.length
      : 0;

    const newLog = {
      id: Date.now(),
      userId: loggedUser,
      date: state.startTime.toISOString().slice(0, 10),
      startAt: state.startTime.toISOString(),
      stopAt: stopAt.toISOString(),
      averageSpeedKmh: Number(average.toFixed(2)),
      above60Count: state.above60Count,
      sampleCount: state.samples.length
    };

    speedLogs.push(newLog);
    saveLocalLogs();

    let syncNote = "Saved locally.";
    try {
      await saveSpeedLogToServer(newLog);
      syncNote = "Saved to server.";
      q("speedSyncBadge").textContent = "Sync: online";
      await refreshSpeedLogs();
    } catch (err) {
      q("speedSyncBadge").textContent = "Sync: pending";
      syncNote = err.message || "Server sync failed; saved locally.";
    }

    state.watchId = null;
    state.isRunning = false;
    state.startTime = null;
    state.samples = [];
    state.above60Count = 0;
    state.lastPoint = null;
    updateControls();
    renderSpeedLogs();
    msg.textContent = `Speed detection stopped. Average speed: ${newLog.averageSpeedKmh.toFixed(2)} km/h. Above 60 count: ${newLog.above60Count}. ${syncNote}`;
  }

  q("loggedUser").textContent = loggedUser;
  q("logoutUserBtn").addEventListener("click", () => {
    sessionStorage.clear();
    window.location.href = "index.html";
  });
  document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => openTab(btn.dataset.tab)));
  q("openSpeedLogsTabBtn").addEventListener("click", () => openTab("speedlogs"));
  q("speedStartBtn").addEventListener("click", startSpeedTracking);
  q("speedStopBtn").addEventListener("click", stopSpeedTracking);
  q("refreshSpeedLogsBtn").addEventListener("click", refreshSpeedLogs);

  tickClock();
  setInterval(tickClock, 1000);
  resetLiveStats();
  renderSpeedLogs();
  refreshSpeedLogs();
}());
