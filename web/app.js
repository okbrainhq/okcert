const token = document.querySelector('meta[name="okcert-token"]')?.content || "";

const el = (id) => document.getElementById(id);

let currentState = null;
let formDirty = false;
let flashTimer = null;

// ---- API helpers ----

async function postJSON(path, payload = {}) {
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-OkCert-Token": token,
    },
    body: JSON.stringify(payload),
  });
  let body = {};
  try {
    body = await res.json();
  } catch {
    body = {};
  }
  if (!res.ok) {
    const err = new Error(body.error || `Request failed (${res.status})`);
    err.field = body.field || "";
    throw err;
  }
  return body;
}

function showFlash(msg) {
  const node = el("flash-good");
  node.textContent = msg;
  node.hidden = false;
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => {
    node.hidden = true;
  }, 4000);
}

function setBusy(btn, busy, busyLabel) {
  if (!btn) return;
  if (busy) {
    btn.dataset.origText = btn.textContent;
    btn.disabled = true;
    if (busyLabel) btn.textContent = busyLabel;
  } else {
    btn.disabled = false;
    if (btn.dataset.origText) {
      btn.textContent = btn.dataset.origText;
      delete btn.dataset.origText;
    }
  }
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = orig; }, 1400);
  } catch {
    // Fallback
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
}

// ---- Rendering ----

function render(state) {
  currentState = state;

  el("version").textContent = state.version ? `v${state.version.replace(/^v/, "")}` : "";
  el("dev-badge").hidden = !state.dev;

  const isServer = state.mode !== "client";
  el("mode-server").setAttribute("aria-pressed", String(isServer));
  el("mode-client").setAttribute("aria-pressed", String(!isServer));
  el("server-view").hidden = !isServer;
  el("client-view").hidden = isServer;

  renderCA(state.ca);
  renderServer(state);
  renderAutostart(state);
  renderClientCerts(state.clientCerts || []);
}

function renderCA(ca) {
  const card = el("ca-card");
  const badge = el("ca-badge");
  const stepNum = el("ca-step-num");

  if (!ca || !ca.initialized) {
    card.dataset.done = "false";
    card.dataset.tone = "";
    stepNum.textContent = "1";
    badge.className = "badge";
    badge.textContent = "Not Initialized";
    el("ca-uninit").hidden = false;
    el("ca-ready").hidden = true;
    return;
  }

  el("ca-uninit").hidden = true;
  el("ca-ready").hidden = false;
  el("ca-cn").textContent = ca.commonName || "okcert Local CA";
  el("ca-expiry").textContent = ca.notAfter || "";
  el("ca-fp").textContent = ca.fingerprint || "";

  const dl = el("btn-ca-download");
  if (ca.downloadName) {
    dl.setAttribute("download", ca.downloadName);
    dl.textContent = `Download ${ca.downloadName}`;
  } else {
    dl.textContent = "Download CA (.crt)";
  }

  if (ca.trusted) {
    card.dataset.done = "true";
    card.dataset.tone = "";
    stepNum.textContent = "✓";
    badge.className = "badge good";
    badge.textContent = "Done · Trusted";
    el("ca-untrusted-notice").hidden = true;
    el("btn-ca-trust").hidden = true;
  } else {
    card.dataset.done = "false";
    card.dataset.tone = "attention";
    stepNum.textContent = "1";
    badge.className = "badge attention";
    badge.textContent = "Not Trusted Locally";
    el("ca-untrusted-notice").hidden = false;
    el("btn-ca-trust").hidden = false;
  }
}

function renderServer(state) {
  const srv = state.server || {};
  const caReady = Boolean(state.ca && state.ca.initialized);
  const card = el("proxy-card");
  const badge = el("server-badge");
  const stepNum = el("server-step-num");

  if (!formDirty) {
    el("input-target").value = srv.target || "";
    el("input-port").value = srv.listenPort || 443;
  }

  const running = Boolean(srv.running);
  if (running) {
    card.dataset.done = "true";
    card.dataset.tone = "";
    stepNum.textContent = "✓";
    badge.className = "badge good";
    badge.textContent = "Running";
  } else if (srv.error) {
    card.dataset.done = "false";
    card.dataset.tone = "error";
    stepNum.textContent = "2";
    badge.className = "badge error";
    badge.textContent = "Error";
  } else {
    card.dataset.done = "false";
    card.dataset.tone = "";
    stepNum.textContent = "2";
    badge.className = "badge";
    badge.textContent = "Stopped";
  }

  const reachBox = el("reach-box");
  if (running && srv.primaryUrl) {
    reachBox.hidden = false;
    el("reach-primary-link").textContent = srv.primaryUrl;
    el("reach-primary-link").href = srv.primaryUrl;
    el("reach-open-btn").href = srv.primaryUrl;
    el("reach-route").textContent = `${srv.primaryUrl} → ${srv.target}`;

    const alts = (srv.urls || []).filter((u) => u !== srv.primaryUrl);
    const altWrap = el("reach-alt");
    altWrap.innerHTML = "";
    if (alts.length > 0) {
      altWrap.hidden = false;
      const lbl = document.createElement("span");
      lbl.className = "muted small";
      lbl.textContent = "Also reachable at:";
      altWrap.appendChild(lbl);
      for (const u of alts) {
        const chip = document.createElement("span");
        chip.className = "alt-chip";
        const a = document.createElement("a");
        a.href = u;
        a.target = "_blank";
        a.rel = "noopener";
        a.textContent = u;
        const cp = document.createElement("button");
        cp.type = "button";
        cp.className = "quiet compact-btn";
        cp.textContent = "Copy";
        cp.addEventListener("click", () => copyText(u, cp));
        chip.append(a, cp);
        altWrap.appendChild(chip);
      }
    } else {
      altWrap.hidden = true;
    }
  } else {
    reachBox.hidden = true;
  }

  const startBtn = el("btn-server-start");
  const restartBtn = el("btn-server-restart");
  const stopBtn = el("btn-server-stop");
  const prereq = el("server-prereq-hint");

  startBtn.hidden = running;
  startBtn.disabled = !caReady;
  prereq.hidden = caReady || running;
  stopBtn.hidden = !running;
  restartBtn.hidden = !running;

  if (srv.error && !el("server-error").textContent) {
    el("server-error").textContent = srv.error;
  }
}

function renderAutostart(state) {
  const btn = el("btn-autostart");
  const enabled = Boolean(state.autostart);
  btn.setAttribute("aria-pressed", String(enabled));
  btn.textContent = enabled ? "Auto-start: ON" : "Auto-start: OFF";
  if (!state.autostartSupported) {
    el("autostart-hint").textContent = "Auto-start the HTTPS server when OkCert launches.";
  } else {
    el("autostart-hint").textContent = enabled
      ? "Enabled — OkCert starts at macOS login and launches the HTTPS server automatically."
      : "Launch OkCert at macOS login and start the HTTPS server automatically.";
  }
}

function renderClientCerts(certs) {
  const count = certs.length;
  el("client-count-badge").textContent = `${count} ${count === 1 ? "certificate" : "certificates"}`;
  el("client-empty").hidden = count > 0;

  const list = el("client-cert-list");
  list.innerHTML = "";

  for (const c of certs) {
    const item = document.createElement("article");
    item.className = "cert-item";
    item.dataset.trusted = String(Boolean(c.trusted));

    const head = document.createElement("div");
    head.className = "cert-head";

    const titleBox = document.createElement("div");
    const title = document.createElement("div");
    title.className = "cert-title";
    title.textContent = c.commonName || c.filename;
    const sub = document.createElement("div");
    sub.className = "cert-file";
    sub.textContent = c.filename;
    titleBox.append(title, sub);

    const badge = document.createElement("span");
    if (c.expired) {
      badge.className = "badge error";
      badge.textContent = "Expired";
    } else if (c.trusted) {
      badge.className = "badge good";
      badge.textContent = "Trusted";
    } else {
      badge.className = "badge attention";
      badge.textContent = "Not Trusted";
    }
    head.append(titleBox, badge);

    const dl = document.createElement("dl");
    dl.className = "facts";
    dl.innerHTML = `<dt>Valid Until</dt><dd></dd><dt>SHA-256</dt><dd class="mono-break"></dd>`;
    const dds = dl.querySelectorAll("dd");
    dds[0].textContent = c.notAfter || "";
    dds[1].textContent = c.fingerprint || c.id;

    const actions = document.createElement("div");
    actions.className = "actions";

    if (!c.trusted) {
      const trustBtn = document.createElement("button");
      trustBtn.type = "button";
      trustBtn.className = "primary compact-btn";
      trustBtn.textContent = "Trust in Keychain";
      trustBtn.addEventListener("click", () => handleTrustClientCert(c, trustBtn));
      actions.appendChild(trustBtn);
    }

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "destructive compact-btn";
    rmBtn.textContent = "Remove";
    rmBtn.addEventListener("click", () => handleRemoveClientCert(c, rmBtn));
    actions.appendChild(rmBtn);

    item.append(head, dl, actions);
    list.appendChild(item);
  }
}

// ---- Actions ----

async function switchMode(mode) {
  try {
    const state = await postJSON("/api/mode", { mode });
    render(state);
  } catch (err) {
    console.error(err);
  }
}

el("mode-server").addEventListener("click", () => switchMode("server"));
el("mode-client").addEventListener("click", () => switchMode("client"));

el("btn-ca-init").addEventListener("click", async () => {
  const btn = el("btn-ca-init");
  el("ca-error").textContent = "";
  setBusy(btn, true, "Waiting for macOS authorization…");
  try {
    const state = await postJSON("/api/ca/init", { force: false });
    render(state);
    showFlash("Local CA initialized and trusted in macOS Keychain.");
  } catch (err) {
    el("ca-error").textContent = err.message;
    refreshState();
  } finally {
    setBusy(btn, false);
  }
});

el("btn-ca-trust").addEventListener("click", async () => {
  const btn = el("btn-ca-trust");
  el("ca-error").textContent = "";
  setBusy(btn, true, "Waiting for macOS authorization…");
  try {
    const state = await postJSON("/api/ca/trust");
    render(state);
    showFlash("Local CA trusted in macOS Keychain.");
  } catch (err) {
    el("ca-error").textContent = err.message;
  } finally {
    setBusy(btn, false);
  }
});

el("btn-ca-reinit").addEventListener("click", () => {
  const dlg = el("reinit-dialog");
  dlg.showModal();
});

el("reinit-dialog").addEventListener("close", async () => {
  const dlg = el("reinit-dialog");
  if (dlg.returnValue !== "confirm") return;
  const btn = el("btn-ca-reinit");
  el("ca-error").textContent = "";
  setBusy(btn, true, "Re-initializing…");
  try {
    const state = await postJSON("/api/ca/init", { force: true });
    render(state);
    showFlash("CA re-initialized and trusted. Download the new .crt for client Macs.");
  } catch (err) {
    el("ca-error").textContent = err.message;
    refreshState();
  } finally {
    setBusy(btn, false);
  }
});

el("input-target").addEventListener("input", () => { formDirty = true; });
el("input-port").addEventListener("input", () => { formDirty = true; });

async function startOrRestartServer(btn) {
  el("server-error").textContent = "";
  const target = el("input-target").value.trim();
  const listenPort = parseInt(el("input-port").value, 10) || 443;
  setBusy(btn, true, "Starting…");
  try {
    const state = await postJSON("/api/server/start", { target, listenPort });
    formDirty = false;
    render(state);
    showFlash(`HTTPS server running at ${state.server.primaryUrl}`);
  } catch (err) {
    el("server-error").textContent = err.message;
  } finally {
    setBusy(btn, false);
  }
}

el("server-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const running = Boolean(currentState?.server?.running);
  startOrRestartServer(running ? el("btn-server-restart") : el("btn-server-start"));
});

el("btn-server-restart").addEventListener("click", () => {
  startOrRestartServer(el("btn-server-restart"));
});

el("btn-server-stop").addEventListener("click", async () => {
  const btn = el("btn-server-stop");
  el("server-error").textContent = "";
  setBusy(btn, true, "Stopping…");
  try {
    const state = await postJSON("/api/server/stop");
    render(state);
    showFlash("HTTPS server stopped.");
  } catch (err) {
    el("server-error").textContent = err.message;
  } finally {
    setBusy(btn, false);
  }
});

el("reach-copy-btn").addEventListener("click", () => {
  const url = currentState?.server?.primaryUrl;
  if (url) copyText(url, el("reach-copy-btn"));
});

el("btn-autostart").addEventListener("click", async () => {
  const btn = el("btn-autostart");
  const next = !Boolean(currentState?.autostart);
  el("server-error").textContent = "";
  setBusy(btn, true);
  try {
    const state = await postJSON("/api/autostart", { enabled: next });
    render(state);
    showFlash(next ? "Auto-start enabled." : "Auto-start disabled.");
  } catch (err) {
    el("server-error").textContent = err.message;
  } finally {
    setBusy(btn, false);
  }
});

// ---- Client mode drag & drop + remove ----

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

async function importClientFiles(fileList) {
  const files = Array.from(fileList || []);
  if (files.length === 0) return;

  const zone = el("client-drop");
  const title = el("drop-title");
  const origTitle = title.textContent;
  el("client-error").textContent = "";
  zone.classList.add("busy");

  let imported = 0;
  try {
    for (const file of files) {
      title.textContent = `Trusting ${file.name} (check macOS prompt)…`;
      const buf = await file.arrayBuffer();
      const dataBase64 = arrayBufferToBase64(buf);
      const state = await postJSON("/api/client/certs", {
        filename: file.name,
        dataBase64,
      });
      render(state);
      imported++;
    }
    if (imported > 0) {
      showFlash(imported === 1 ? "CA certificate imported and trusted." : `${imported} CA certificates imported and trusted.`);
    }
  } catch (err) {
    el("client-error").textContent = err.message;
  } finally {
    title.textContent = origTitle;
    zone.classList.remove("busy");
    el("client-file-input").value = "";
  }
}

const dropZone = el("client-drop");
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("over");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("over"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("over");
  importClientFiles(e.dataTransfer?.files);
});
el("client-file-input").addEventListener("change", (e) => {
  importClientFiles(e.target.files);
});

async function handleTrustClientCert(cert, btn) {
  el("client-error").textContent = "";
  setBusy(btn, true, "Trusting…");
  try {
    const state = await postJSON("/api/client/certs/trust", { id: cert.id });
    render(state);
    showFlash(`Trusted ${cert.commonName || cert.filename}.`);
  } catch (err) {
    el("client-error").textContent = err.message;
  } finally {
    setBusy(btn, false);
  }
}

let pendingRemove = null;

function handleRemoveClientCert(cert, btn) {
  pendingRemove = { cert, btn };
  el("remove-cert-text").textContent = `Remove "${cert.commonName || cert.filename}" (${cert.filename}) and untrust it from macOS Keychain?`;
  el("remove-cert-dialog").showModal();
}

el("remove-cert-dialog").addEventListener("close", async () => {
  const dlg = el("remove-cert-dialog");
  const req = pendingRemove;
  pendingRemove = null;
  if (dlg.returnValue !== "confirm" || !req) return;

  el("client-error").textContent = "";
  setBusy(req.btn, true, "Removing…");
  try {
    const state = await postJSON("/api/client/certs/remove", { id: req.cert.id });
    render(state);
    showFlash(`Removed ${req.cert.commonName || req.cert.filename}.`);
  } catch (err) {
    el("client-error").textContent = err.message;
    setBusy(req.btn, false);
  }
});

// ---- Live SSE + log rendering ----

function appendLogs(first, lines) {
  const logEl = el("log");
  if (first) logEl.innerHTML = "";
  if (!lines || lines.length === 0) return;
  const frag = document.createDocumentFragment();
  for (const l of lines) {
    const div = document.createElement("div");
    div.className = l.level || "";
    const t = document.createElement("time");
    t.textContent = l.time || "";
    div.append(t, document.createTextNode(`[${l.level}] ${l.msg}`));
    frag.appendChild(div);
  }
  logEl.appendChild(frag);
  logEl.scrollTop = logEl.scrollHeight;
}

async function refreshState() {
  try {
    const res = await fetch("/api/state");
    if (res.ok) {
      render(await res.json());
    }
  } catch {
    // ignore; SSE handles reconnect notice
  }
}

function connectEvents() {
  const es = new EventSource("/api/events");
  es.addEventListener("open", () => {
    el("offline-banner").hidden = true;
  });
  es.addEventListener("state", (e) => {
    el("offline-banner").hidden = true;
    try {
      render(JSON.parse(e.data));
    } catch {
      // ignore malformed
    }
  });
  es.addEventListener("log", (e) => {
    try {
      const data = JSON.parse(e.data);
      appendLogs(data.first, data.lines);
    } catch {
      // ignore
    }
  });
  es.addEventListener("error", () => {
    el("offline-banner").hidden = false;
  });
}

refreshState();
connectEvents();
