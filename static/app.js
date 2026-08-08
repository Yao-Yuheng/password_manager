let sessionToken = "";

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (sessionToken) {
    headers["X-Session-Token"] = sessionToken;
  }
  const response = await fetch(path, { ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || "Request failed");
  }
  return data;
}

function setStatus(message) {
  document.getElementById("status").textContent = message;
}

function renderEntries(entries) {
  const body = document.getElementById("entriesBody");
  body.innerHTML = "";

  for (const entry of entries) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${entry.id}</td>
      <td>${entry.service}</td>
      <td>${entry.username}</td>
      <td>
        <div class="actions">
          <button data-view="${entry.id}">View</button>
          <button class="secondary" data-delete="${entry.id}">Delete</button>
        </div>
      </td>
    `;
    body.appendChild(tr);
  }
}

async function loadEntries() {
  if (!sessionToken) {
    renderEntries([]);
    return;
  }

  const entries = await api("/api/entries", { method: "GET" });
  renderEntries(entries);
}

async function refreshStatus() {
  const status = await api("/api/status", { method: "GET" });
  if (!status.initialized) {
    setStatus("Vault not initialized");
    return;
  }
  if (!status.unlocked || !sessionToken) {
    setStatus("Vault locked");
    return;
  }
  setStatus("Vault unlocked");
}

document.getElementById("initForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const master_password = document.getElementById("initMaster").value;
  try {
    await api("/api/init", { method: "POST", body: JSON.stringify({ master_password }) });
    setStatus("Vault initialized. Unlock to continue.");
  } catch (error) {
    setStatus(error.message);
  }
});

document.getElementById("unlockForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const master_password = document.getElementById("unlockMaster").value;
  try {
    const data = await api("/api/unlock", { method: "POST", body: JSON.stringify({ master_password }) });
    sessionToken = data.token;
    await refreshStatus();
    await loadEntries();
  } catch (error) {
    setStatus(error.message);
  }
});

document.getElementById("lockBtn").addEventListener("click", async () => {
  if (!sessionToken) {
    setStatus("Vault already locked");
    return;
  }
  try {
    await api("/api/lock", { method: "POST" });
  } finally {
    sessionToken = "";
    document.getElementById("entryDetail").textContent = "";
    document.getElementById("detailCard").classList.add("hidden");
    await refreshStatus();
    await loadEntries();
  }
});

document.getElementById("entryForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!sessionToken) {
    setStatus("Unlock vault first");
    return;
  }

  const payload = {
    service: document.getElementById("service").value,
    username: document.getElementById("username").value,
    password: document.getElementById("password").value,
    notes: document.getElementById("notes").value,
  };

  try {
    await api("/api/entries", { method: "POST", body: JSON.stringify(payload) });
    setStatus("Entry added");
    event.target.reset();
    await loadEntries();
  } catch (error) {
    setStatus(error.message);
  }
});

document.getElementById("entriesBody").addEventListener("click", async (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) {
    return;
  }

  const viewId = target.getAttribute("data-view");
  if (viewId) {
    try {
      const data = await api(`/api/entries/${viewId}`, { method: "GET" });
      document.getElementById("entryDetail").textContent = JSON.stringify(data, null, 2);
      document.getElementById("detailCard").classList.remove("hidden");
    } catch (error) {
      setStatus(error.message);
    }
    return;
  }

  const deleteId = target.getAttribute("data-delete");
  if (deleteId) {
    try {
      await api(`/api/entries/${deleteId}`, { method: "DELETE" });
      setStatus("Entry deleted");
      await loadEntries();
    } catch (error) {
      setStatus(error.message);
    }
  }
});

(async () => {
  try {
    await refreshStatus();
  } catch {
    setStatus("Unable to reach local API");
  }
})();
