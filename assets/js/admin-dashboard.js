(function () {
  const admin = sessionStorage.getItem("vsms_admin");
  if (!admin) {
    window.location.href = "index.html";
    return;
  }

  const role = sessionStorage.getItem("vsms_role") || "admin";
  const isAdmin = role === "admin";
  const token = sessionStorage.getItem("vsms_token") || "";
  const csrf = sessionStorage.getItem("vsms_csrf") || "";
  const DB_KEY = "vsms_speed_logs";
  let speedLogs = JSON.parse(localStorage.getItem(DB_KEY) || "[]");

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

  function setMsg(id, message, ok = true) {
    const el = q(id);
    el.textContent = message;
    el.className = `msg ${ok ? "ok" : "error"}`;
  }

  function formatDateOnly(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "-" : date.toLocaleDateString();
  }

  function formatTimeOnly(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "-" : date.toLocaleTimeString();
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

  function saveLocalLogs() {
    localStorage.setItem(DB_KEY, JSON.stringify(speedLogs));
  }

  function readUserForm() {
    return {
      username: q("newUsername").value.trim(),
      password: q("newUserPassword").value,
      role: q("newUserRole").value
    };
  }

  function renderUsers(users) {
    q("usersTable").innerHTML = users.length
      ? users.map((u) => `<tr><td>${u.username}</td><td>${u.role}</td><td>${u.created_at || ""}</td></tr>`).join("")
      : `<tr><td colspan="3">No users found.</td></tr>`;
  }

  async function loadUsers() {
    if (!isAdmin) {
      setMsg("usersMsg", "Only admin can manage users.", false);
      return;
    }
    const res = await apiFetch("/api/users");
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Unable to load users");
    renderUsers(Array.isArray(data.users) ? data.users : []);
    setMsg("usersMsg", `Users loaded: ${(data.users || []).length}`, true);
  }

  async function createUser() {
    const form = readUserForm();
    if (!form.username || !form.password || !form.role) {
      setMsg("usersMsg", "Username, password and role are required.", false);
      return;
    }
    const res = await apiFetch("/api/users", { method: "POST", body: JSON.stringify(form) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Create user failed");
    q("newUserPassword").value = "";
    setMsg("usersMsg", "User created.", true);
    await loadUsers();
  }

  async function updateUser() {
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
      body: JSON.stringify(patch)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Update user failed");
    q("newUserPassword").value = "";
    setMsg("usersMsg", "User updated.", true);
    await loadUsers();
  }

  async function deleteUser() {
    const username = q("newUsername").value.trim();
    if (!username) {
      setMsg("usersMsg", "Username is required to delete.", false);
      return;
    }
    const res = await apiFetch(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Delete user failed");
    setMsg("usersMsg", "User deleted.", true);
    await loadUsers();
  }

  function renderSpeedLogs() {
    const rows = [...speedLogs].sort((a, b) => new Date(b.startAt) - new Date(a.startAt)).map((log) => `
      <tr>
        <td><input type="checkbox" class="speedlog-check" data-id="${log.id || ""}" data-key="${speedLogKey(log)}"></td>
        <td>${log.userId || log.user || ""}</td>
        <td>${formatDateOnly(log.date || log.startAt)}</td>
        <td>${formatTimeOnly(log.startAt)}</td>
        <td>${formatTimeOnly(log.stopAt)}</td>
        <td>${Number(log.averageSpeedKmh ?? log.averageSpeed ?? 0).toFixed(2)}</td>
        <td>${Number(log.above60Count ?? log.over60Count ?? 0)}</td>
      </tr>
    `);
    q("speedLogsTable").innerHTML = rows.length ? rows.join("") : `<tr><td colspan="7">No speed logs available yet.</td></tr>`;
    setMsg("speedLogsMsg", `Total speed sessions: ${speedLogs.length}`, true);
  }

  async function refreshSpeedLogs() {
    try {
      const res = await apiFetch("/api/db");
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Unable to fetch speed logs");
      speedLogs = Array.isArray(data.speedLogs) ? data.speedLogs : [];
      saveLocalLogs();
      renderSpeedLogs();
      setMsg("speedLogsMsg", "Speed logs refreshed from server.", true);
    } catch (err) {
      renderSpeedLogs();
      setMsg("speedLogsMsg", err.message || "Could not refresh from server. Showing local cached speed logs.", false);
    }
  }

  async function deleteSpeedLogs(ids = []) {
    const res = await apiFetch("/api/speed-logs", {
      method: "DELETE",
      body: JSON.stringify({ ids })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Could not delete speed logs");
    return data.deleted || 0;
  }

  async function clearSelectedLogs() {
    const selected = [...document.querySelectorAll(".speedlog-check:checked")];
    const selectedIds = selected.map((x) => Number(x.dataset.id)).filter((id) => Number.isInteger(id) && id > 0);
    if (!selected.length) {
      setMsg("speedLogsMsg", "No speed logs selected.", false);
      return;
    }
    if (!selectedIds.length) {
      setMsg("speedLogsMsg", "Selected logs are local-only. Refresh from server before deleting.", false);
      return;
    }
    const deleted = await deleteSpeedLogs(selectedIds);
    await refreshSpeedLogs();
    setMsg("speedLogsMsg", `Cleared ${deleted} selected speed log(s).`, true);
  }

  async function clearAllLogs() {
    const deleted = await deleteSpeedLogs([]);
    await refreshSpeedLogs();
    setMsg("speedLogsMsg", `Cleared all ${deleted} speed log(s).`, true);
  }

  q("adminName").textContent = admin;
  q("operatorRole").textContent = role;
  q("logoutAdminBtn").addEventListener("click", () => {
    sessionStorage.clear();
    window.location.href = "index.html";
  });

  if (!isAdmin) {
    ["createUserBtn", "updateUserBtn", "deleteUserBtn", "refreshUsersBtn", "newUsername", "newUserPassword", "newUserRole"].forEach((id) => {
      q(id).disabled = true;
    });
  }

  q("refreshUsersBtn").addEventListener("click", () => loadUsers().catch((err) => setMsg("usersMsg", err.message, false)));
  q("createUserBtn").addEventListener("click", () => createUser().catch((err) => setMsg("usersMsg", err.message, false)));
  q("updateUserBtn").addEventListener("click", () => updateUser().catch((err) => setMsg("usersMsg", err.message, false)));
  q("deleteUserBtn").addEventListener("click", () => deleteUser().catch((err) => setMsg("usersMsg", err.message, false)));
  q("refreshSpeedLogsAdmin").addEventListener("click", refreshSpeedLogs);
  q("clearSelectedSpeedLogsAdmin").addEventListener("click", () => clearSelectedLogs().catch((err) => setMsg("speedLogsMsg", err.message, false)));
  q("clearAllSpeedLogsAdmin").addEventListener("click", () => clearAllLogs().catch((err) => setMsg("speedLogsMsg", err.message, false)));

  renderSpeedLogs();
  refreshSpeedLogs();
  if (isAdmin) loadUsers().catch((err) => setMsg("usersMsg", err.message, false));
}());
