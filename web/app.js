const token = document.querySelector('meta[name="okcert-token"]')?.content || "";

const el = (id) => document.getElementById(id);

let currentState = null;
let formDirty = false;
let flashTimer = null;
let trustPollTimer = null;
let lastClientCertsKey = "";
let prevCATrusted = null;
let prevClientTrusted = new Map();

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
  const wasCATrusted = prevCATrusted;
  const nowCATrusted = Boolean(state?.ca?.initialized && state?.ca?.trusted);

  let clientJustTrusted = false;
  const nextClientTrusted = new Map();
  for (const c of state?.clientCerts || []) {
    nextClientTrusted.set(c.id, Boolean(c.trusted));
    if (prevClientTrusted.get(c.id) === false && c.trusted) {
      clientJustTrusted = true;
    }
  }

  currentState = state;
  prevCATrusted = state?.ca?.initialized ? nowCATrusted : null;
  prevClientTrusted = nextClientTrusted;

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
  syncTrustPolling(state);

  if (wasCATrusted === false && nowCATrusted) {
    el("ca-error").textContent = "";
    showFlash("Local CA is now trusted in macOS Keychain.");
  } else if (clientJustTrusted) {
    el("client-error").textContent = "";
    showFlash("CA certificate is now trusted in macOS Keychain.");
  }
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

  const trustBox = el("ca-trust-box");
  const trustCmdEl = el("ca-trust-cmd");
  const copyBtn = el("btn-ca-copy-cmd");

  if (ca.trusted) {
    card.dataset.done = "true";
    card.dataset.tone = "";
    stepNum.textContent = "✓";
    badge.className = "badge good";
    badge.textContent = "Done · Trusted";
    trustBox.hidden = true;
    dl.classList.add("primary");
  } else {
    card.dataset.done = "false";
    card.dataset.tone = "attention";
    stepNum.textContent = "1";
    badge.className = "badge attention";
    badge.textContent = "Action Needed · Trust in Terminal";
    trustBox.hidden = false;
    const cmd = ca.trustCommand || (ca.certPath ? `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain '${ca.certPath}'` : "");
    if (trustCmdEl.textContent !== cmd) {
      trustCmdEl.textContent = cmd;
    }
    copyBtn.hidden = !cmd;
    dl.classList.remove("primary");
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

  const key = JSON.stringify(certs);
  if (key === lastClientCertsKey) {
    return;
  }
  lastClientCertsKey = key;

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

    item.append(head, dl);

    if (!c.trusted && c.trustCommand) {
      const cmdBox = document.createElement("div");
      cmdBox.className = "cmd-box";

      const lbl = document.createElement("span");
      lbl.className = "cmd-label";
      lbl.textContent = "Run in Terminal to Trust";

      const pre = document.createElement("pre");
      pre.className = "cmd-code";
      pre.textContent = c.trustCommand;

      const cmdActions = document.createElement("div");
      cmdActions.className = "actions";

      const cpBtn = document.createElement("button");
      cpBtn.type = "button";
      cpBtn.className = "primary compact-btn";
      cpBtn.textContent = "Copy Command";
      cpBtn.addEventListener("click", () => copyText(c.trustCommand, cpBtn));

      const checkBtn = document.createElement("button");
      checkBtn.type = "button";
      checkBtn.className = "compact-btn";
      checkBtn.textContent = "Check Trust Status";
      checkBtn.addEventListener("click", () => handleTrustClientCert(c, checkBtn));

      cmdActions.append(cpBtn, checkBtn);
      cmdBox.append(lbl, pre, cmdActions);
      item.appendChild(cmdBox);
    }

    const actions = document.createElement("div");
    actions.className = "actions";

    if (!c.trusted && !c.trustCommand) {
      const trustBtn = document.createElement("button");
      trustBtn.type = "button";
      trustBtn.className = "primary compact-btn";
      trustBtn.textContent = "Check Trust Status";
      trustBtn.addEventListener("click", () => handleTrustClientCert(c, trustBtn));
      actions.appendChild(trustBtn);
    }

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "destructive compact-btn";
    rmBtn.textContent = "Remove";
    rmBtn.addEventListener("click", () => handleRemoveClientCert(c, rmBtn));
    actions.appendChild(rmBtn);

    item.appendChild(actions);
    list.appendChild(item);
  }
}

function needsTrustPoll(state) {
  if (!state) return false;
  if (state.ca && state.ca.initialized && !state.ca.trusted) return true;
  if ((state.clientCerts || []).some((c) => !c.trusted)) return true;
  if (el("remove-cert-dialog")?.open) return true;
  return false;
}

function syncTrustPolling(state) {
  if (needsTrustPoll(state)) {
    if (!trustPollTimer) {
      trustPollTimer = setInterval(() => {
        if (!document.hidden) refreshState();
      }, 2500);
    }
  } else if (trustPollTimer) {
    clearInterval(trustPollTimer);
    trustPollTimer = null;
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
  setBusy(btn, true, "Initializing…");
  try {
    const state = await postJSON("/api/ca/init", { force: false });
    render(state);
    if (state.ca?.trusted) {
      showFlash("Local CA initialized and trusted in macOS Keychain.");
    } else {
      showFlash("Local CA created. Run the Terminal command below to trust it locally.");
    }
  } catch (err) {
    el("ca-error").textContent = err.message;
    refreshState();
  } finally {
    setBusy(btn, false);
  }
});

el("btn-ca-copy-cmd").addEventListener("click", () => {
  const cmd = el("ca-trust-cmd").textContent;
  if (cmd) copyText(cmd, el("btn-ca-copy-cmd"));
});

el("btn-ca-trust").addEventListener("click", async () => {
  const btn = el("btn-ca-trust");
  el("ca-error").textContent = "";
  setBusy(btn, true, "Checking…");
  try {
    const state = await postJSON("/api/ca/trust");
    render(state);
    showFlash("Local CA is trusted in macOS Keychain.");
  } catch (err) {
    el("ca-error").textContent = err.message;
    refreshState();
  } finally {
    setBusy(btn, false);
  }
});

el("btn-ca-reinit").addEventListener("click", () => {
  const dlg = el("reinit-dialog");
  const untrustCmd = currentState?.ca?.trusted ? currentState.ca.untrustCommand : "";
  el("reinit-untrust-wrap").hidden = !untrustCmd;
  el("reinit-untrust-cmd").textContent = untrustCmd || "";
  dlg.showModal();
});

el("btn-reinit-copy-cmd").addEventListener("click", () => {
  const cmd = el("reinit-untrust-cmd").textContent;
  if (cmd) copyText(cmd, el("btn-reinit-copy-cmd"));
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
    if (state.ca?.trusted) {
      showFlash("CA re-initialized and trusted. Download the new .crt for client Macs.");
    } else {
      showFlash("CA re-initialized. Run the new Terminal command to trust it locally.");
    }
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
  let needsTrust = 0;
  try {
    for (const file of files) {
      title.textContent = `Importing ${file.name}…`;
      const buf = await file.arrayBuffer();
      const dataBase64 = arrayBufferToBase64(buf);
      const state = await postJSON("/api/client/certs", {
        filename: file.name,
        dataBase64,
      });
      render(state);
      imported++;
      if ((state.clientCerts || []).some((c) => !c.trusted)) {
        needsTrust++;
      }
    }
    if (imported > 0) {
      if (needsTrust > 0) {
        showFlash(imported === 1
          ? "CA certificate imported. Run the Terminal command below to trust it."
          : `${imported} CA certificates imported. Run the Terminal commands below to trust them.`);
      } else {
        showFlash(imported === 1
          ? "CA certificate imported (already trusted)."
          : `${imported} CA certificates imported and trusted.`);
      }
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
  setBusy(btn, true, "Checking…");
  try {
    const state = await postJSON("/api/client/certs/trust", { id: cert.id });
    render(state);
    showFlash(`Verified trust for ${cert.commonName || cert.filename}.`);
  } catch (err) {
    el("client-error").textContent = err.message;
    refreshState();
  } finally {
    setBusy(btn, false);
  }
}

let pendingRemove = null;

function handleRemoveClientCert(cert, btn) {
  pendingRemove = { cert, btn };
  const name = cert.commonName || cert.filename;
  const dlg = el("remove-cert-dialog");
  el("remove-cert-error").textContent = "";
  if (cert.trusted && cert.untrustCommand) {
    el("remove-cert-heading").textContent = "Remove Trusted CA Certificate?";
    el("remove-cert-text").textContent = `"${name}" (${cert.filename}) is currently trusted in macOS System Keychain.`;
    el("remove-cert-cmd-wrap").hidden = false;
    el("remove-cert-cmd").textContent = cert.untrustCommand;
    el("btn-remove-confirm").textContent = "Check & Remove";
  } else {
    el("remove-cert-heading").textContent = "Remove CA Certificate?";
    el("remove-cert-text").textContent = `Remove "${name}" (${cert.filename}) from OkCert?`;
    el("remove-cert-cmd-wrap").hidden = true;
    el("remove-cert-cmd").textContent = "";
    el("btn-remove-confirm").textContent = "Remove";
  }
  dlg.showModal();
  syncTrustPolling(currentState);
}

el("btn-remove-copy-cmd").addEventListener("click", () => {
  const cmd = el("remove-cert-cmd").textContent;
  if (cmd) copyText(cmd, el("btn-remove-copy-cmd"));
});

el("btn-remove-cancel").addEventListener("click", () => {
  el("remove-cert-dialog").close("cancel");
});

el("remove-cert-dialog").addEventListener("close", () => {
  pendingRemove = null;
  syncTrustPolling(currentState);
});

el("btn-remove-confirm").addEventListener("click", async () => {
  const req = pendingRemove;
  if (!req) return;
  const confirmBtn = el("btn-remove-confirm");
  el("remove-cert-error").textContent = "";
  el("client-error").textContent = "";
  setBusy(confirmBtn, true, "Checking…");
  try {
    const state = await postJSON("/api/client/certs/remove", { id: req.cert.id });
    el("remove-cert-dialog").close("confirm");
    render(state);
    showFlash(`Removed ${req.cert.commonName || req.cert.filename}.`);
  } catch (err) {
    el("remove-cert-error").textContent = err.message;
    refreshState();
  } finally {
    setBusy(confirmBtn, false);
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

window.addEventListener("focus", () => {
  if (needsTrustPoll(currentState)) refreshState();
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && needsTrustPoll(currentState)) refreshState();
});

refreshState();
connectEvents();
