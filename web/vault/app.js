import {optionsFromJSON, publicCredential} from "/passkey.js";
import {b64, unb64, b64url, bytes, seal, open, prfKey, newRoot, sign, envelope, verify, digest, openEnvelope} from "/crypto.js";
import {verifiedABIs, downloadABI} from "/sourcify.js";
import {restoredIdentityName} from "/identity-names.js";
import {formatDuration, createRequestStatus, updateRequestCountdowns} from "/request-time.js";
import {
  classifyFortitudeRecord,
  isCanonicalShieldedFortitude,
  requestsFingerprint,
  isUserCancelledError,
  prepareLocalFile,
  triggerDownloadLink,
  shareLocalFile,
  createFortitudeExporter,
} from "/fortitude-export.js";

const $ = (id) => document.getElementById(id);
let session, root, vault, wrappedKey, credentialID, version = 0, mode = "generate", restoring = false, backupFile, restorePreview;
let epoch = 0;
let worker, nextID = 0;
const pending = new Map();
let toastTimer;
let onlineAgents = new Set();
let mcpTokens = [];
let exportedSecretState = null;
const activeExportURLs = new Set();
let exportAutoClearTimer = null;
let exportDialogGeneration = 0;
let exportCeremonyInFlight = false;
let reviewInFlight = false;
let lastRequestsFingerprint = "";

function toast(message, error = false) {
  const el = $("toast");
  const dialog = [...document.querySelectorAll("dialog[open]")].at(-1);
  (dialog || document.body).append(el);
  el.textContent = message;
  el.classList.toggle("error", error);
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, error ? 12000 : 5000);
}

async function action(button, fn) {
  if (button?.disabled) return;
  if (button) button.disabled = true;
  try {
    return await fn();
  } catch (e) {
    toast(e.message || "Something went wrong. Please try again.", true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const generation = epoch;
  const r = await fetch("/api/v1" + path, {
    method,
    headers: {"Content-Type": "application/json"},
    credentials: "same-origin",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json();
  if (generation !== epoch) throw new Error("Session changed; operation cancelled");
  if (!r.ok) {
    if (r.status === 401) lock();
    throw new Error(data.error || "Request failed");
  }
  return data;
}

function ensureWorker() {
  if (!worker) {
    worker = new Worker("/worker.js");
    worker.onmessage = ({data}) => {
      if (data.ready) return;
      const waiter = pending.get(data.id);
      if (!waiter) return;
      pending.delete(data.id);
      data.error ? waiter.reject(new Error(data.error)) : waiter.resolve(data.result);
    };
    worker.onerror = () => {
      for (const p of pending.values()) p.reject(new Error("Browser worker failed. Reload before trying again."));
      pending.clear();
      worker.terminate();
      worker = null;
    };
  }
  return worker;
}

function work(input) {
  if (!root || !session) return Promise.reject(new Error("Vault is locked"));
  const w = ensureWorker();
  const id = ++nextID;
  return new Promise((resolve, reject) => {
    pending.set(id, {resolve, reject});
    w.postMessage({id, input});
  });
}

function show(view) {
  for (const id of ["auth-view", "unlock-view", "vault-view"]) {
    $(id).hidden = id !== view;
  }
  $("signout").hidden = view === "auth-view";
  const pill = $("account-pill");
  if (pill) {
    pill.hidden = view === "auth-view" || !session?.name;
    pill.textContent = session?.name || "";
  }
}

function trackExportURL(url) {
  activeExportURLs.add(url);
}

function clearExportDialog() {
  exportDialogGeneration++;
  clearTimeout(exportAutoClearTimer);
  exportAutoClearTimer = null;
  exportedSecretState = null;
  for (const url of activeExportURLs) {
    try { URL.revokeObjectURL(url); } catch {}
  }
  activeExportURLs.clear();
  const content = $("export-content");
  if (content) {
    for (const input of content.querySelectorAll("input,textarea")) {
      input.value = "";
      if (input.type === "checkbox") input.checked = false;
    }
    content.replaceChildren();
  }
  const actions = $("export-generic-actions");
  if (actions) actions.hidden = false;
  const warning = $("export-warning");
  if (warning) {
    warning.textContent = "Private material verified with your passkey. Keep it off shared screens, clipboards, and logs. Closing this sheet clears it immediately.";
  }
}

function lock() {
  epoch++;
  if (session) localStorage.removeItem(cacheName());
  if (worker) {
    worker.terminate();
    worker = null;
  }
  for (const waiter of pending.values()) waiter.reject(new Error("Vault locked; operation cancelled"));
  pending.clear();
  root = null;
  vault = null;
  session = null;
  wrappedKey = null;
  credentialID = null;
  version = 0;
  backupFile = null;
  restorePreview = null;
  selectedRequest = null;
  providers = null;
  managementAction = null;
  onlineAgents = new Set();
  mcpTokens = [];
  exportCeremonyInFlight = false;
  reviewInFlight = false;
  lastRequestsFingerprint = "";
  clearExportDialog();
  for (const form of document.querySelectorAll("form")) form.reset();
  for (const input of document.querySelectorAll("input,textarea")) {
    if (input.type !== "button" && input.type !== "submit") input.value = "";
  }
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
  for (const id of ["identity-list", "device-list", "owner-list", "request-list", "review-content", "restore-preview", "credential-fields", "mcp-token-list", "website-list", "export-content"]) {
    $(id)?.replaceChildren();
  }
  show("auth-view");
}

function node(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}

function cacheName() { return "grexie-vault/unlock/v1/" + session.userId; }

async function remember() {
  const wrapping = await api("/session/wrapping-key", {});
  const key = unb64(wrapping.key);
  try {
    const generation = epoch;
    const box = await seal(key, wrapping.context, root);
    if (generation !== epoch || !session) throw new Error("Vault locked");
    localStorage.setItem(cacheName(), JSON.stringify({context: wrapping.context, box, expiresAt: wrapping.expiresAt}));
  } finally {
    key.fill(0);
  }
}

async function rehydrate() {
  const cache = cacheName();
  const generation = epoch;
  const text = localStorage.getItem(cache);
  if (!text) return false;
  try {
    const saved = JSON.parse(text);
    if (Date.parse(saved.expiresAt) <= Date.now()) throw new Error("expired");
    const wrapping = await api("/session/wrapping-key", {});
    if (wrapping.context !== saved.context) throw new Error("session changed");
    const key = unb64(wrapping.key);
    try {
      const opened = await open(key, saved.context, saved.box);
      if (generation !== epoch) throw new Error("Vault locked");
      root = opened;
    } finally {
      key.fill(0);
    }
    await loadData();
    return true;
  } catch {
    root = null;
    localStorage.removeItem(cache);
    return false;
  }
}

async function loadData() {
  const generation = epoch;
  const record = await api("/vault");
  version = record.version;
  if (!record.vault) {
    vault = {version: 1, identities: [], devices: [], delegates: []};
    return;
  }
  wrappedKey = record.vault.wrappedKey;
  credentialID = record.vault.credential;
  const key = unb64(root.key);
  try {
    const opened = await open(key, `grexie-vault/data/v1:${session.userId}:${version}`, record.vault.data);
    if (generation !== epoch) throw new Error("Vault locked");
    vault = opened;
  } finally {
    key.fill(0);
  }
  if (vault.version !== 1 || !Array.isArray(vault.identities)) throw new Error("Unsupported vault data");
  vault.devices ??= [];
  vault.delegates ??= [];
  show("vault-view");
  ensureWorker();
  render();
  refreshSettingsMeta();
}

async function publishCatalog() {
  const identities = vault.identities.map(({secret, ...publicIdentity}) => publicIdentity);
  for (const device of vault.devices) {
    const signed = await sign(root, "catalog", {
      ownerId: session.userId,
      identities,
      walletPermissions: (vault.walletPermissions || []).filter(p => p.deviceId === device.id),
      updatedAt: new Date().toISOString(),
    });
    const box = await envelope(device.boxPublic, `catalog:${device.id}`, signed);
    try {
      await api("/catalog", {deviceId: device.id, box});
    } catch {
      toast("Saved. Public identity sync needs another try.", true);
    }
  }
}

async function save(next, revokeIdentities = []) {
  const generation = epoch;
  if (!root || !session) throw new Error("Vault is locked");
  const key = unb64(root.key);
  let data;
  try {
    data = await seal(key, `grexie-vault/data/v1:${session.userId}:${version + 1}`, next);
  } finally {
    key.fill(0);
  }
  if (generation !== epoch) throw new Error("Vault locked; save cancelled");
  const result = await api("/vault", {version, vault: {wrappedKey, data, credential: credentialID}, revokeIdentities}, "PUT");
  if (generation !== epoch) throw new Error("Vault locked; save cancelled");
  version = result.version;
  vault = next;
  show("vault-view");
  render();
  await publishCatalog();
}

async function unlockWith(credential) {
  const generation = epoch;
  const prf = credential.getClientExtensionResults().prf?.results?.first;
  const key = await prfKey(prf, session.userId, credential.id);
  const record = await api("/vault");
  version = record.version;
  credentialID = credential.id;
  try {
    if (record.vault) {
      if (record.vault.credential !== credential.id) throw new Error("This vault is encrypted for a different passkey");
      wrappedKey = record.vault.wrappedKey;
      const opened = await open(key, `grexie-vault/root/v1:${session.userId}:${credential.id}`, wrappedKey);
      if (generation !== epoch) throw new Error("Vault locked");
      root = opened;
      await loadData();
    } else {
      const created = await newRoot();
      if (generation !== epoch) throw new Error("Vault locked");
      root = created;
      wrappedKey = await seal(key, `grexie-vault/root/v1:${session.userId}:${credential.id}`, root);
      vault = {version: 1, identities: [], devices: [], delegates: []};
      await save(vault);
    }
  } finally {
    key.fill(0);
    if (prf) new Uint8Array(prf).fill(0);
  }
  await remember();
}

async function freshPasskey(purpose = "") {
  const start = await api("/auth/unlock/begin", {purpose});
  const credential = await navigator.credentials.get({publicKey: optionsFromJSON(start.options)});
  const result = await api("/auth/unlock/finish", {
    ceremony: start.ceremony,
    credential: publicCredential(credential, start.options),
  });
  return {credential, verification: result.verification};
}

$("login").onclick = () => action($("login"), async () => {
  const start = await api("/auth/login/begin", {});
  const credential = await navigator.credentials.get({publicKey: optionsFromJSON(start.options)});
  await api("/auth/login/finish", {ceremony: start.ceremony, credential: publicCredential(credential, start.options)});
  session = await api("/session");
  show("unlock-view");
  await unlockWith(credential);
});

$("register-form").onsubmit = (event) => {
  event.preventDefault();
  action(event.submitter, async () => {
    const start = await api("/auth/register/begin", {name: $("account-name").value});
    const credential = await navigator.credentials.create({publicKey: optionsFromJSON(start.options)});
    await api("/auth/register/finish", {ceremony: start.ceremony, credential: publicCredential(credential, start.options)});
    session = await api("/session");
    show("unlock-view");
    toast("Passkey created. Unlock your vault to finish setup.");
  });
};

$("unlock").onclick = () => action($("unlock"), async () => {
  const {credential} = await freshPasskey();
  await unlockWith(credential);
});

$("signout").onclick = () => action($("signout"), async () => {
  await api("/logout", {});
  if (session) localStorage.removeItem(cacheName());
  lock();
  if (worker) {
    worker.terminate();
    worker = null;
  }
});

function selectTab(tab) {
  if (!["identities", "requests", "settings"].includes(tab)) return;
  const hash = tab === "requests" ? "#requests" : "";
  if (location.hash !== hash) history.replaceState(null, "", location.pathname + location.search + hash);
  for (const b of document.querySelectorAll("[data-tab]")) b.classList.toggle("selected", b.dataset.tab === tab);
  for (const name of ["identities", "requests", "settings"]) $(name + "-panel").hidden = name !== tab;
  if (tab === "requests") refreshRequests();
  if (tab === "settings") refreshSettingsMeta();
}

for (const button of document.querySelectorAll("[data-tab]")) button.onclick = () => selectTab(button.dataset.tab);
window.addEventListener("hashchange", () => selectTab(location.hash.slice(1) || "identities"));
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.addEventListener("message", event => {
    if (event.data?.type === "show-requests") selectTab("requests");
  });
}
for (const button of document.querySelectorAll("[data-close]")) button.onclick = () => $(button.dataset.close).close();

function glyphSymbol(type) {
  switch (type) {
    case "ssh": return ">_";
    case "aws": return "AWS";
    case "github": return "GH";
    case "cloudflare": return "CF";
    case "docker": return "DK";
    case "ethereum": return "◇";
    case "bitcoin": return "₿";
    case "fortitude": return "⚡";
    case "login": return "⌘";
    case "payment-card": return "▭";
    default: return "🔑";
  }
}

async function refreshSettingsMeta() {
  if (!root || !session) return;
  const mcpUrl = $("mcp-endpoint-url");
  if (mcpUrl) mcpUrl.textContent = location.origin + "/mcp";
  try {
    const [onlineRes, tokensRes] = await Promise.all([api("/agents/online"), api("/mcp/tokens")]);
    onlineAgents = new Set((onlineRes.agents || []).map(a => a.agentId));
    mcpTokens = tokensRes.tokens || [];
    if (vault) renderSettings();
  } catch {
    // Non-fatal while offline or unauthenticated.
  }
}

$("copy-mcp-url")?.addEventListener("click", () => action($("copy-mcp-url"), async () => {
  await navigator.clipboard.writeText(location.origin + "/mcp");
  toast("MCP endpoint URL copied");
}));

function renderSettings() {
  $("device-list").replaceChildren(...vault.devices.map(d => {
    const row = node("div", undefined, "device-row");
    const details = node("div");
    const heading = node("h3", d.name);
    if (d.role === "agent") {
      const isOnline = onlineAgents.has(d.id);
      const pill = node("span", isOnline ? "Online" : "Offline", "badge" + (isOnline ? " green" : ""));
      const dot = node("span", undefined, "status-dot" + (isOnline ? " online" : ""));
      pill.prepend(dot);
      heading.append(pill);
    }
    details.append(heading, node("p", d.role === "agent" ? "Decrypting / signing node" : "Requesting client"));
    const remove = node("button", "Unpair", "text-button danger-text");
    remove.setAttribute("aria-label", `Unpair ${d.name}`);
    remove.onclick = () => confirmManagement(
      "Unpair device?",
      d.name,
      "New requests, MCP connections, and active key access will be revoked. Existing SSH connections can remain open. Pair this device again to reconnect.",
      "Unpair device",
      async () => {
        await api(`/devices/${encodeURIComponent(d.id)}/revoke`, {});
        await save({...vault, devices: vault.devices.filter(item => item.id !== d.id)});
        refreshSettingsMeta();
        return "Device unpaired and access revoked";
      },
    );
    row.append(details, remove);
    return row;
  }));

  const mcpList = $("mcp-token-list");
  if (mcpList) {
    if (!mcpTokens.length) {
      mcpList.replaceChildren(node("p", "No MCP clients connected yet. Point your MCP client to the endpoint above and approve with your passkey.", "fine-print"));
    } else {
      mcpList.replaceChildren(...mcpTokens.map(t => {
        const row = node("div", undefined, "device-row");
        const details = node("div");
        const agentName = vault.devices.find(d => d.id === t.agentId)?.name || "Paired node";
        const heading = node("h3", t.clientName || "MCP Client");
        const pill = node("span", t.agentOnline ? "Node online" : "Node offline", "badge" + (t.agentOnline ? " green" : ""));
        pill.prepend(node("span", undefined, "status-dot" + (t.agentOnline ? " online" : "")));
        heading.append(pill);
        details.append(
          heading,
          node("p", `Node: ${agentName} · Scopes: ${(t.scopes || []).join(", ")}`),
          node("p", `Expires ${new Date(t.expiresAt).toLocaleDateString()}`),
        );
        const revokeBtn = node("button", "Revoke", "text-button danger-text");
        revokeBtn.setAttribute("aria-label", `Revoke ${t.clientName}`);
        revokeBtn.onclick = () => confirmManagement(
          "Revoke MCP client?",
          t.clientName || "MCP Client",
          "This client will immediately lose access to Vault and any active MCP leases on your decrypting node will be dropped.",
          "Revoke access",
          async () => {
            await api(`/mcp/tokens/${encodeURIComponent(t.id)}/revoke`, {});
            await refreshSettingsMeta();
            return "MCP connection revoked";
          },
        );
        row.append(details, revokeBtn);
        return row;
      }));
    }
  }
}

function render() {
  const list = $("identity-list");
  list.replaceChildren();
  $("identity-empty").hidden = !!vault.identities.length;

  for (const identity of vault.identities) {
    const card = node("article", undefined, "identity-card");
    const glyph = node("div", glyphSymbol(identity.type), "identity-glyph");
    glyph.dataset.type = identity.type;
    const details = node("div", undefined, "identity-details");
    const title = node("h2", identity.name);
    if (identity.type === "fortitude") {
      const fortKind = classifyFortitudeRecord(identity);
      const badgeLabel = fortKind === "shielded"
        ? "fortitude · shielded"
        : fortKind === "legacy-signing"
          ? "fortitude · legacy signing-only"
          : "fortitude";
      const badgeClass = fortKind === "legacy-signing" ? "badge amber" : "badge";
      title.append(node("span", badgeLabel + (identity.threshold ? " · all owners" : ""), badgeClass));
      if (fortKind === "shielded") {
        const recv = identity.publicKey || "";
        const preview = recv.length > 36 ? recv.slice(0, 22) + "…" + recv.slice(-10) : recv;
        details.append(title, node("p", identity.address || "", "fortitude-public-value"), node("p", preview, "fine-print"));
      } else if (fortKind === "legacy-signing") {
        details.append(
          title,
          node("p", identity.address || "", "fortitude-public-value"),
          node("p", "Legacy signing-only key (ML-DSA-65; no forts1: receiving address)", "fine-print"),
        );
      } else {
        details.append(title, node("p", identity.address || "", "fortitude-public-value"));
      }
    } else {
      title.append(node("span", identity.type + (identity.threshold ? " · all owners" : ""), "badge"));
      details.append(title, node("p", identity.address || identity.publicKey));
    }

    const actions = node("div", undefined, "identity-actions");
    if (identity.type === "fortitude") {
      if (isCanonicalShieldedFortitude(identity)) {
        const copyRecv = node("button", "Copy forts1:", "text-button");
        copyRecv.onclick = () => action(copyRecv, async () => {
          await navigator.clipboard.writeText(identity.publicKey || "");
          toast("Fortitude receiving address copied");
        });
        actions.append(copyRecv);
      }
      const copyId = node("button", "Copy fort1", "text-button");
      copyId.onclick = () => action(copyId, async () => {
        await navigator.clipboard.writeText(identity.address || "");
        toast("Fortitude display ID copied");
      });
      const expBtn = node("button", "Export", "text-button accent-text");
      expBtn.setAttribute("aria-label", `Export ${identity.name}`);
      expBtn.onclick = () => action(expBtn, () => exportPrivateKey(identity));
      actions.append(copyId, expBtn);
    } else {
      const copy = node("button", "Copy", "text-button");
      copy.onclick = () => action(copy, async () => {
        await navigator.clipboard.writeText(identity.type === "ssh" ? identity.publicKey : identity.address || identity.publicKey);
        toast("Public identity copied");
      });

      const expBtn = node("button", "Export", "text-button accent-text");
      expBtn.setAttribute("aria-label", `Export ${identity.name}`);
      expBtn.onclick = () => action(expBtn, () => exportPrivateKey(identity));
      actions.append(copy, expBtn);
    }

    const remove = node("button", "Delete", "text-button danger-text");
    remove.setAttribute("aria-label", `Delete ${identity.name}`);
    remove.onclick = () => confirmManagement(
      "Delete identity?",
      identity.name,
      "Active access to this identity will be revoked. You will need the original key or an encrypted backup to restore it.",
      "Delete identity",
      async () => {
        await save(
          {...vault, identities: vault.identities.filter(i => i.id !== identity.id)},
          [{name: identity.name, type: identity.type, network: identity.network || ""}],
        );
        return "Identity deleted and access revoked";
      },
    );
    actions.append(remove);
    card.append(glyph, details, actions);
    list.append(card);
  }

  renderSettings();

  $("website-list").replaceChildren(...(vault.walletPermissions || []).map(p => {
    const row = node("div", undefined, "device-row");
    const details = node("div");
    const remove = node("button", "Disconnect", "text-button danger-text");
    details.append(
      node("h3", p.origin),
      node("p", `${p.identity} · ${vault.devices.find(d => d.id === p.deviceId)?.name || "Paired device"}`),
      node("p", `Connected ${new Date(p.createdAt).toLocaleDateString()}`),
    );
    remove.setAttribute("aria-label", `Disconnect ${p.origin}`);
    remove.onclick = () => confirmManagement(
      "Disconnect website?",
      p.origin,
      "This website will stop receiving your address. Each signature already requires its own approval. Existing signatures and on-chain permissions cannot be recalled.",
      "Disconnect",
      async () => {
        await save({...vault, walletPermissions: (vault.walletPermissions || []).filter(x => x.id !== p.id)});
        const pendingReqs = await api("/requests");
        for (const r of pendingReqs.requests || []) {
          try {
            const d = vault.devices.find(item => item.id === r.deviceId);
            const spec = await verify(d.publicKey, "request", r.signed);
            if (spec.kind !== "wallet-sign" || r.deviceId !== p.deviceId) continue;
            const payload = JSON.parse(new TextDecoder().decode(unb64(spec.payload)));
            if (payload.origin === p.origin) await api(`/requests/${r.id}/${r.status === "pending" ? "decline" : "revoke"}`, {});
          } catch {}
        }
        return "Website disconnected";
      },
    );
    row.append(details, remove);
    return row;
  }));

  $("owner-list").replaceChildren(...vault.delegates.map(o => node("p", o.name || o.id)));
  if (!vault.delegates.length) $("owner-list").append(node("p", "No delegated owners yet.", "fine-print"));
}

function renderPreparedSaveControls(container, prepared, labelPrefix) {
  container.replaceChildren();
  const row = node("div", undefined, "fortitude-export-actions");
  const dlLink = node("a", `Save ${labelPrefix} file`, "button pill");
  dlLink.href = prepared.blobUrl;
  dlLink.download = prepared.filename;
  dlLink.rel = "noopener";
  dlLink.onclick = () => {
    toast("File save started on this device");
  };
  row.append(dlLink);
  if (prepared.canShare && prepared.file) {
    const shareBtn = node("button", "Save via Share Sheet", "button outline pill");
    shareBtn.type = "button";
    shareBtn.onclick = () => action(shareBtn, async () => {
      exportCeremonyInFlight = true;
      try {
        const outcome = await shareLocalFile({file: prepared.file, filename: prepared.filename});
        toast(outcome.cancelled ? "Share cancelled" : "Saved via Share Sheet");
      } finally {
        exportCeremonyInFlight = false;
      }
    });
    row.append(shareBtn);
  }
  const note = node("p", `Ready locally: ${prepared.filename}. Never uploaded to Grexie Vault or copied to clipboard.`, "fine-print compact");
  container.append(note, row);
}

async function openFortitudeExportDialog(identity) {
  const fortKind = classifyFortitudeRecord(identity);
  if (fortKind === "unknown") {
    throw new Error("Unsupported Fortitude record format");
  }
  const guardEpoch = epoch;
  const dialogGen = ++exportDialogGeneration;
  const isSessionFresh = (tok) => tok.epoch === epoch && tok.dialogGen === exportDialogGeneration && Boolean(root && session);
  const guardToken = {epoch: guardEpoch, dialogGen};

  const exporter = createFortitudeExporter({
    freshPasskey,
    verifyWithServer: (identityId, verification) => api("/identities/export-verify", {identityId, verification}),
    work,
    isSessionFresh,
    prepareFile: (opts) => prepareLocalFile({...opts, trackUrl: trackExportURL}),
  });

  try {
    await exporter.verifyFreshExport(identity, guardToken);
  } catch (err) {
    if (isUserCancelledError(err)) {
      toast("Export cancelled");
      return;
    }
    throw err;
  }

  clearExportDialog();
  const activeGuard = {epoch: guardEpoch, dialogGen: exportDialogGeneration};
  const isStillActive = () => isSessionFresh(activeGuard);

  $("export-title").textContent = `Export ${identity.name}`;
  $("export-generic-actions").hidden = true;
  const warningEl = $("export-warning");
  if (warningEl) {
    warningEl.textContent = fortKind === "legacy-signing"
      ? "Legacy ML-DSA-65 signing-only key (no forts1: shielded receiving address). Private keys stay strictly on this device and are never copied to the clipboard or sent to any server."
      : "Canonical Fortitude shielded wallet. Private keys stay strictly on this device and are never copied to the clipboard or sent to any server.";
  }

  const content = $("export-content");
  const fields = [
    {label: "Identity", value: identity.name},
    {label: "Format", value: fortKind === "legacy-signing" ? "Legacy signing-only (ML-DSA-65)" : "Canonical shielded wallet (forts1:)"},
    {label: "Network", value: identity.network || "mainnet"},
    {label: "Display ID", value: identity.address || ""},
  ];
  if (fortKind === "shielded") {
    fields.push({label: "Address SHA3-256", value: identity.addressHash || ""});
    const recv = identity.publicKey || "";
    fields.push({label: "Receiving address", value: recv.length > 44 ? recv.slice(0, 26) + "…" + recv.slice(-12) : recv});
  } else {
    fields.push({label: "Receiving address", value: "None (legacy signing-only record)"});
  }
  addFields(content, fields);

  // Section 1 (Recommended): Password-encrypted single-record portable recovery file.
  const encSection = node("section", undefined, "fortitude-export-section");
  encSection.append(
    node("h3", "1. Encrypted recovery file (recommended)"),
    node("p", "Creates an Argon2id + AES-256-GCM encrypted backup file for this single record inside your browser. Restore it later from Settings → Restore backup."),
  );
  const encPassLabel = node("label", "Export password (min 12 characters)");
  const encPass = node("input");
  encPass.type = "password";
  encPass.id = "fort-export-password";
  encPass.autocomplete = "new-password";
  encPass.setAttribute("data-1p-ignore", "true");
  encPass.setAttribute("data-lpignore", "true");
  encPassLabel.htmlFor = encPass.id;

  const encConfirmLabel = node("label", "Confirm export password");
  const encConfirm = node("input");
  encConfirm.type = "password";
  encConfirm.id = "fort-export-password-confirm";
  encConfirm.autocomplete = "new-password";
  encConfirm.setAttribute("data-1p-ignore", "true");
  encConfirm.setAttribute("data-lpignore", "true");
  encConfirmLabel.htmlFor = encConfirm.id;

  const encResult = node("div");
  const encBtn = node("button", "Encrypt recovery file", "button pill");
  encBtn.type = "button";
  encBtn.onclick = () => action(encBtn, async () => {
    const pw = encPass.value;
    const cf = encConfirm.value;
    const prepared = await exporter.buildEncryptedExport(identity, pw, cf, activeGuard);
    encPass.value = "";
    encConfirm.value = "";
    if (!isStillActive()) return;
    renderPreparedSaveControls(encResult, prepared, "encrypted");
    triggerDownloadLink({blobUrl: prepared.blobUrl, filename: prepared.filename});
    toast("Encrypted recovery file ready");
  });
  const encActions = node("div", undefined, "fortitude-export-actions");
  encActions.append(encBtn);
  encSection.append(encPassLabel, encPass, encConfirmLabel, encConfirm, encActions, encResult);
  content.append(encSection);

  // Section 2 (Explicit opt-in): Unencrypted interoperable private key recovery JSON.
  const rawSection = node("section", undefined, "fortitude-export-section export-danger-box");
  rawSection.append(
    node("h3", "2. Unencrypted interoperable recovery file"),
    node("p", fortKind === "legacy-signing"
      ? "Downloads a plaintext JSON file containing this legacy ML-DSA-65 seed and any auxiliary fields stored in the record, plus fort-crypto PqKeypair JSON. Anyone with this file can sign as this identity."
      : "Downloads a plaintext JSON file containing the spend key, ML-KEM-768 viewing seed, and ML-DSA-65 identity seed in both Vault and fort-crypto ShieldedWallet formats. Anyone with this file can spend and decrypt funds."),
  );
  const ackLabel = node("label", undefined, "export-ack-row");
  const ackBox = node("input");
  ackBox.type = "checkbox";
  ackBox.id = "fort-export-ack";
  ackLabel.append(ackBox, node("span", "I understand this file contains unencrypted private keys and want to download it locally on this device."));

  const rawResult = node("div");
  const rawBtn = node("button", "Verify with passkey & prepare file", "button danger pill");
  rawBtn.type = "button";
  rawBtn.disabled = true;
  ackBox.onchange = () => { rawBtn.disabled = !ackBox.checked; };
  rawBtn.onclick = () => action(rawBtn, async () => {
    exportCeremonyInFlight = true;
    let outcome;
    try {
      outcome = await exporter.buildInteroperableExport(identity, ackBox.checked, activeGuard);
    } catch (err) {
      if (isUserCancelledError(err)) {
        toast("Interoperable export cancelled");
        return;
      }
      throw err;
    } finally {
      exportCeremonyInFlight = false;
      rawBtn.disabled = !ackBox.checked;
    }
    if (!isStillActive()) return;
    renderPreparedSaveControls(rawResult, outcome.prepared, "unencrypted recovery");
    toast("Recovery file prepared locally — tap Save or Share Sheet below");
  });
  // Re-sync ack-gated disabled state after action()'s finally block clears button.disabled.
  const origOnclick = rawBtn.onclick;
  rawBtn.onclick = () => {
    Promise.resolve(origOnclick()).finally(() => {
      if (ackBox.isConnected) rawBtn.disabled = !ackBox.checked;
    });
  };
  const rawActions = node("div", undefined, "fortitude-export-actions");
  rawActions.append(rawBtn);
  rawSection.append(ackLabel, rawActions, rawResult);
  content.append(rawSection);

  clearTimeout(exportAutoClearTimer);
  exportAutoClearTimer = setTimeout(() => {
    if ($("export-dialog")?.open) $("export-dialog").close();
  }, 120000);
  if (!$("export-dialog").open) $("export-dialog").showModal();
}

// Passkey-verified private key export on mobile, tablet, or desktop browser.
async function exportPrivateKey(identity) {
  if (identity.threshold) throw new Error("Threshold shares cannot be exported as a single private key");
  if (identity.type === "fortitude") {
    return openFortitudeExportDialog(identity);
  }
  const generation = epoch;
  const {credential, verification} = await freshPasskey("export:" + identity.id);
  const prf = credential.getClientExtensionResults().prf?.results?.first;
  if (prf) new Uint8Array(prf).fill(0);
  if (generation !== epoch || !root || !session) throw new Error("Session changed; export cancelled");
  await api("/identities/export-verify", {identityId: identity.id, verification});
  if (generation !== epoch || !root || !session) throw new Error("Session changed; export cancelled");

  clearExportDialog();
  const rawText = new TextDecoder().decode(unb64(identity.secret));
  const safeName = identity.name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-|-$/g, "") || "identity";
  const content = $("export-content");
  content.replaceChildren();
  $("export-title").textContent = `Export ${identity.name}`;

  if (identity.type === "ssh") {
    exportedSecretState = {copyText: rawText, filename: `${safeName}.pem`, fileText: rawText, mime: "application/x-pem-file"};
    addFields(content, [
      {label: "Identity", value: `${identity.name} (SSH)`},
      {label: "Public fingerprint", value: identity.address || ""},
    ]);
    content.append(node("pre", rawText, "export-block"));
  } else if (identity.type === "ethereum") {
    const hexKey = rawText.startsWith("0x") ? rawText : "0x" + rawText;
    const jsonExport = JSON.stringify({name: identity.name, type: "ethereum", address: identity.address, privateKey: hexKey}, null, 2);
    exportedSecretState = {copyText: hexKey, filename: `${safeName}-ethereum.json`, fileText: jsonExport, mime: "application/json"};
    addFields(content, [
      {label: "Ethereum address", value: identity.address || ""},
      {label: "Private key (hex)", value: hexKey},
    ]);
  } else if (identity.type === "bitcoin") {
    const jsonExport = JSON.stringify({name: identity.name, type: "bitcoin", network: identity.network || "mainnet", address: identity.address, wif: rawText}, null, 2);
    exportedSecretState = {copyText: rawText, filename: `${safeName}-bitcoin.json`, fileText: jsonExport, mime: "application/json"};
    addFields(content, [
      {label: "Bitcoin address", value: `${identity.address || ""} (${identity.network || "mainnet"})`},
      {label: "Private key (WIF)", value: rawText},
    ]);
  } else {
    let parsed;
    try { parsed = JSON.parse(rawText); } catch { parsed = null; }
    const jsonExport = parsed ? JSON.stringify(parsed, null, 2) : rawText;
    exportedSecretState = {copyText: jsonExport, filename: `${safeName}-${identity.type}.json`, fileText: jsonExport, mime: "application/json"};
    if (parsed?.fields && typeof parsed.fields === "object") {
      const list = node("div", undefined, "export-field-list");
      for (const [k, v] of Object.entries(parsed.fields)) {
        if (v === "") continue;
        const row = node("div", undefined, "export-field-row");
        const box = node("div");
        box.append(node("span", k, "export-field-label"), node("span", String(v), "export-field-value"));
        const cp = node("button", "Copy", "text-button accent-text");
        cp.type = "button";
        cp.onclick = () => action(cp, async () => {
          await navigator.clipboard.writeText(String(v));
          toast(`${k} copied`);
        });
        row.append(box, cp);
        list.append(row);
      }
      content.append(list);
    } else {
      content.append(node("pre", jsonExport, "export-block"));
    }
  }
  $("export-dialog").showModal();
}

$("export-dialog")?.addEventListener("close", clearExportDialog);
$("export-copy")?.addEventListener("click", () => action($("export-copy"), async () => {
  if (!exportedSecretState) throw new Error("Nothing to copy");
  await navigator.clipboard.writeText(exportedSecretState.copyText);
  toast("Private key copied to clipboard");
}));
$("export-download")?.addEventListener("click", () => action($("export-download"), async () => {
  if (!exportedSecretState) throw new Error("Nothing to download");
  const prepared = prepareLocalFile({
    filename: exportedSecretState.filename,
    text: exportedSecretState.fileText,
    mime: exportedSecretState.mime,
    trackUrl: trackExportURL,
  });
  triggerDownloadLink({blobUrl: prepared.blobUrl, filename: prepared.filename});
  toast("Private key file downloaded");
}));

$("import-key-file-btn")?.addEventListener("click", () => $("import-key-file")?.click());
$("import-key-file")?.addEventListener("change", () => action(null, async () => {
  const file = $("import-key-file").files?.[0];
  if (!file) return;
  if (file.size > 65536) {
    $("import-key-file").value = "";
    throw new Error("Key or recovery file exceeds 64 KiB");
  }
  const text = await file.text();
  $("import-key-file").value = "";
  $("private-key").value = text;
  toast("Recovery file loaded locally — verify name and network before saving");
}));

let managementAction;
function confirmManagement(title, name, message, label, run) {
  managementAction = run;
  $("management-title").textContent = title;
  $("management-name").textContent = name;
  $("management-description").textContent = message;
  $("management-confirm").textContent = label;
  $("management-dialog").showModal();
}
$("management-dialog").addEventListener("close", () => { managementAction = null; });
$("management-confirm").onclick = () => action($("management-confirm"), async () => {
  const run = managementAction;
  if (!run) throw new Error("Select an identity or device first");
  const message = await run();
  $("management-dialog").close();
  toast(message);
});

function openIdentity(next) {
  $("identity-form").reset();
  setMode(next);
  $("identity-dialog").showModal();
}
$("add-identity").onclick = () => openIdentity("generate");
$("import-identity").onclick = () => openIdentity("import");
$("identity-dialog").addEventListener("close", () => {
  $("identity-form").reset();
  $("credential-fields").replaceChildren();
});

function setMode(next) {
  mode = next;
  for (const b of document.querySelectorAll("[data-mode]")) b.classList.toggle("selected", b.dataset.mode === mode);
  updateType();
}
for (const b of document.querySelectorAll("[data-mode]")) b.onclick = () => setMode(b.dataset.mode);

let providers;
async function updateType() {
  const type = $("identity-type").value;
  const isKey = ["ssh", "ethereum", "bitcoin", "fortitude"].includes(type);
  $("identity-title").textContent = !isKey ? "Add credentials" : mode === "import" ? "Import an identity" : "Create an identity";
  $("identity-modes").hidden = !isKey;
  $("import-note").hidden = !isKey || mode !== "import";
  $("save-identity").textContent = mode === "import" ? "Encrypt and save identity" : "Create identity";
  $("network-field").hidden = type !== "bitcoin";
  const fortNetField = $("fortitude-network-field");
  if (fortNetField) fortNetField.hidden = type !== "fortitude";
  $("key-passphrase").hidden = type !== "ssh";
  document.querySelector('label[for="key-passphrase"]').hidden = type !== "ssh";
  $("passphrase-note").hidden = type !== "ssh";
  $("credential-fields").hidden = isKey;
  $("import-fields").hidden = !isKey || mode !== "import";
  $("private-key").required = isKey && mode === "import";
  $("generation-note").hidden = !isKey || mode === "import";
  for (const button of document.querySelectorAll("[data-mode]")) button.disabled = !isKey;
  if (!isKey) {
    $("save-identity").textContent = "Encrypt and save credentials";
    providers ??= await work({action: "providers"});
    const fields = $("credential-fields");
    fields.replaceChildren();
    for (const f of providers[type].fields) {
      const label = node("label", f.label);
      const input = node("input");
      input.id = "credential-" + f.name;
      label.htmlFor = input.id;
      input.required = f.required;
      input.type = f.secret ? "password" : "text";
      input.autocomplete = "off";
      input.spellcheck = false;
      input.setAttribute("data-1p-ignore", "");
      fields.append(label, input);
    }
    if (type === "payment-card") {
      fields.append(node("p", "CVVs stay on your own device and are excluded from cloud storage and backups.", "fine-print"));
    }
  }
}
$("identity-type").onchange = updateType;

$("identity-form").onsubmit = event => {
  event.preventDefault();
  action(event.submitter, async () => {
    const name = $("identity-name").value.trim();
    const type = $("identity-type").value;
    if (vault.identities.some(i => i.name === name && i.type === type)) {
      throw new Error("An identity with this name and type already exists");
    }
    if (mode === "generate" && type !== "ssh" && vault.delegates.length) {
      throw new Error("Use a shared-key ceremony to include your delegated owners");
    }
    const isKey = ["ssh", "ethereum", "bitcoin", "fortitude"].includes(type);
    let key = $("private-key").value;
    if (!isKey) {
      const fields = {};
      for (const f of providers[type].fields) fields[f.name] = $("credential-" + f.name).value;
      key = JSON.stringify({provider: type, fields});
    }
    const identity = await work({
      action: isKey ? mode : "import",
      name,
      type,
      network: type === "bitcoin" ? $("identity-network").value : type === "fortitude" ? ($("fortitude-network")?.value || "mainnet") : "",
      key,
      password: $("key-passphrase").value,
    });
    if (type === "fortitude" && mode === "generate" && !isCanonicalShieldedFortitude(identity)) {
      throw new Error("Reload Vault before creating a Fortitude shielded wallet");
    }
    await save({...vault, identities: [...vault.identities, identity]});
    $("identity-form").reset();
    $("identity-dialog").close();
    toast("Identity encrypted and saved");
  });
};

function beginBackup(isRestore) {
  restoring = isRestore;
  restorePreview = null;
  $("backup-form").reset();
  $("restore-preview").replaceChildren();
  $("backup-title").textContent = isRestore ? "Restore encrypted backup" : "Download encrypted backup";
  $("backup-description").textContent = isRestore
    ? "Enter the password used to encrypt this file. You can review its identities before saving."
    : "Choose a strong password. Keep it separately from the backup file.";
  $("confirm-password-field").hidden = isRestore;
  $("backup-submit").textContent = isRestore ? "Decrypt and preview" : "Encrypt and download";
  $("backup-password").autocomplete = isRestore ? "current-password" : "new-password";
  $("backup-dialog").showModal();
}
$("backup").onclick = () => beginBackup(false);
$("restore").onclick = () => $("backup-file").click();
$("backup-file").onchange = () => action(null, async () => {
  const file = $("backup-file").files[0];
  if (!file) return;
  if (file.size > 12 * 1024 * 1024) throw new Error("Backup exceeds 12 MiB");
  backupFile = await file.text();
  $("backup-file").value = "";
  beginBackup(true);
});

function download(name, body) {
  const href = URL.createObjectURL(new Blob([body], {type: "application/json"}));
  const a = node("a");
  a.href = href;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}

$("backup-form").onsubmit = event => {
  event.preventDefault();
  action(event.submitter, async () => {
    if (!restoring) {
      const password = $("backup-password").value;
      if (password !== $("backup-password-confirm").value) throw new Error("The backup passwords do not match");
      const encrypted = await work({action: "backup-encrypt", password, data: JSON.stringify({version: 1, identities: vault.identities})});
      download(`grexie-vault-backup-${new Date().toISOString().slice(0, 10)}.json`, encrypted);
      $("backup-form").reset();
      $("backup-dialog").close();
      toast("Encrypted backup downloaded");
      return;
    }
    if (!restorePreview) {
      const decoded = await work({action: "backup-decrypt", password: $("backup-password").value, data: backupFile});
      $("backup-password").value = "";
      backupFile = null;
      restorePreview = [];
      const names = new Set(vault.identities.map(i => i.type + "\0" + i.name));
      for (const identity of decoded.identities) {
        const duplicate = vault.identities.some(i =>
          i.id === identity.id ||
          (["ssh", "ethereum", "bitcoin", "fortitude"].includes(identity.type) && i.type === identity.type && i.network === identity.network && i.publicKey === identity.publicKey)
        );
        let name = identity.name;
        let count = 1;
        while (names.has(identity.type + "\0" + name) && !duplicate) name = restoredIdentityName(identity.name, count++);
        $("restore-preview").append(node(
          "div",
          duplicate ? `${identity.name} — already present; will be skipped` : `${name} — ${identity.type}${identity.threshold ? " (your share only)" : ""}`,
          "restore-row",
        ));
        if (!duplicate) {
          names.add(identity.type + "\0" + name);
          const restored = {...identity, name, id: b64url(crypto.getRandomValues(new Uint8Array(24)))};
          await work({action: "validate", data: JSON.stringify(restored)});
          restorePreview.push(restored);
        }
      }
      $("backup-submit").textContent = `Restore ${restorePreview.length} identities`;
      $("backup-password").required = false;
      $("backup-password").hidden = true;
      document.querySelector('label[for="backup-password"]').hidden = true;
      return;
    }
    await save({...vault, identities: [...vault.identities, ...restorePreview]});
    restorePreview = null;
    $("backup-dialog").close();
    toast("Backup restored; existing identities preserved");
  });
};

$("backup-dialog").addEventListener("close", () => {
  restorePreview = null;
  backupFile = null;
  $("backup-form").reset();
  $("backup-password").hidden = false;
  $("backup-password").required = true;
  document.querySelector('label[for="backup-password"]').hidden = false;
});

// Request display is built from signed device data and local decoders.
let selectedRequest;
$("review-dialog").addEventListener("close", () => {
  selectedRequest = null;
  $("review-content").replaceChildren();
});

function matchBundleItem(item) {
  return vault.identities.filter(i =>
    (!item.identity || i.name === item.identity) &&
    i.type === item.identityType &&
    (item.identityType !== "credentials" || i.network === item.network)
  );
}

function describeBundleItemKind(item) {
  if (item.kind === "aws-sts" || item.awsMode === "sts") {
    return item.roleArn ? "AWS STS AssumeRole" : "AWS STS Temporary Session";
  }
  if (item.kind === "ssh-proxy") {
    const target = (item.sshUser ? item.sshUser + "@" : "") + item.sshHost + (item.sshPort ? ":" + item.sshPort : "");
    return `Proxied SSH to ${target}`;
  }
  if (item.kind === "ssh") return "SSH signing lease";
  if (item.kind === "age") return "Age decryption lease";
  return "Reusable credential lease";
}

async function refreshRequests(force = false) {
  if (!root) return;
  if (!force && (reviewInFlight || $("review-dialog")?.open)) return;
  try {
    const result = await api("/requests");
    if (!force && (reviewInFlight || $("review-dialog")?.open)) return;
    const requests = result.requests || [];
    const fp = requestsFingerprint(requests);
    $("request-count").textContent = requests.length ? String(requests.length) : "";
    $("request-empty").hidden = !!requests.length;
    if (!force && fp === lastRequestsFingerprint) {
      updateRequestCountdowns();
      return;
    }
    lastRequestsFingerprint = fp;
    $("request-list").replaceChildren();

    for (const request of requests) {
      let previewSpec = {};
      try { previewSpec = JSON.parse(new TextDecoder().decode(unb64(request.signed.payload))); } catch {}
      const card = node("article", undefined, "identity-card");
      const text = node("div", undefined, "identity-details");
      const statusRow = createRequestStatus(request);
      if (request.renewOf || previewSpec.renewOf) {
        statusRow.append(node("span", "Renewal", "badge blue"));
      }
      if (previewSpec.kind === "bundle" && Array.isArray(previewSpec.items)) {
        statusRow.append(node("span", `${previewSpec.items.length} ${previewSpec.items.length === 1 ? "key" : "keys"}`, "badge green"));
      }
      if (previewSpec.clientName) {
        statusRow.append(node("span", previewSpec.clientName, "badge"));
      }
      text.append(statusRow, node("h2", request.session || "Access request"), node("p", request.reason || "Review this request"));

      const button = node("button", "Review", "button outline small pill");
      button.disabled = request.status === "pending" && !request.receiver && previewSpec.managed === true;
      if (button.disabled) text.append(node("p", "Waiting for the signing device", "fine-print"));
      button.onclick = () => action(button, () => reviewRequest(request, button));
      card.append(text, button);
      $("request-list").append(card);
    }
  } catch (e) {
    if (!String(e.message).includes("not found")) toast(e.message, true);
  }
}

function addFields(container, fields) {
  const dl = node("dl", undefined, "review-fields");
  for (const field of fields) {
    const row = node("div");
    row.append(node("dt", field.label), node("dd", field.value));
    dl.append(row);
  }
  container.append(dl);
}

function addCall(container, call) {
  const box = node("div", undefined, "decoded-call");
  box.append(node("h3", call.method));
  addFields(box, call.arguments || []);
  if (call.warning) box.append(node("p", call.warning, "warning"));
  for (const child of call.children || []) addCall(box, child);
  container.append(box);
}

async function walletContractReview(content, tx, generation) {
  if (!tx.to || (tx.data || tx.input || "0x").length < 10) return;
  const container = node("div");
  content.append(container);
  try {
    const found = await verifiedABIs(tx.chainId, tx.to);
    if (generation !== epoch) throw new Error("Vault locked");
    let decoded = false;
    for (const contract of found.contracts) {
      try {
        const call = await work({action: "decode-abi", abi: JSON.stringify(contract.abi), data: tx.data || tx.input});
        addCall(container, call);
        decoded = true;
        break;
      } catch {}
    }
    if (!decoded) container.append(node("p", "The method could not be decoded; inspect the exact calldata.", "warning"));
    for (const warning of found.warnings) container.append(node("p", warning, "warning"));
  } catch {
    container.append(node("p", "Contract ABI unavailable. Standard method decoding and the exact calldata are shown above.", "warning"));
  }
}

async function reviewRequest(request, triggerButton = null) {
  if (reviewInFlight || $("review-dialog")?.open) return;
  reviewInFlight = true;
  const originalLabel = triggerButton?.textContent;
  if (triggerButton) triggerButton.textContent = "Opening…";
  try {
  const generation = epoch;
  const device = vault.devices.find(d => d.id === request.deviceId);
  if (!device) throw new Error("This device is not pinned in your vault. Pair it before approving.");
  const spec = await verify(device.publicKey, "request", request.signed);
  if (spec.id !== request.id || spec.deviceId !== device.id || (Date.parse(spec.expiresAt) <= Date.now() && request.status === "pending")) {
    throw new Error("Request identity mismatch");
  }
  await work({action: "validate-request", data: JSON.stringify(spec)});
  selectedRequest = {request, spec, device};
  $("approve-request").hidden = request.status !== "pending";
  $("decline-request").textContent = request.status === "approved" ? "Revoke access" : "Decline";

  const content = $("review-content");
  const statusRow = createRequestStatus(request);
  if (spec.renewOf) statusRow.append(node("span", "Lease renewal", "badge blue"));
  if (spec.clientName) statusRow.append(node("span", spec.clientName, "badge"));
  content.replaceChildren(statusRow, node("p", spec.reason, "request-reason"));

  if (spec.kind === "bundle") {
    content.append(node("h2", spec.renewOf ? `Renew ${spec.items.length} grouped ${spec.items.length === 1 ? "key" : "keys"}` : `Allow ${spec.items.length} grouped ${spec.items.length === 1 ? "key" : "keys"}`));
    addFields(content, [
      {label: "Session", value: spec.session},
      {label: "Requested by", value: spec.clientName ? `${spec.clientName} via ${device.name}` : device.name},
      {label: "Lease duration", value: formatDuration(spec.duration)},
    ]);
    const list = node("div", undefined, "bundle-items");
    let hasSTS = false;
    let hasRawCred = false;
    let hasSSHProxy = false;
    let hasSSHProxyShell = false;
    for (const item of spec.items) {
      const row = node("div", undefined, "bundle-item-row");
      const left = node("div");
      const label = item.identity || `Only matching ${item.identityType}`;
      left.append(node("strong", label), node("span", describeBundleItemKind(item)));
      if (item.roleArn) left.append(node("code", item.roleArn));
      if (item.kind === "ssh-proxy") {
        hasSSHProxy = true;
        const details = [];
        details.push(`Host: ${item.sshHost}${item.sshPort ? ":" + item.sshPort : ""}`);
        details.push(`User: ${item.sshUser || "from decrypting node ~/.ssh/config"}`);
        if (item.proxyJump) details.push(`ProxyJump: ${item.proxyJump}`);
        if (item.useSshConfig) details.push("Uses decrypting node ~/.ssh/config");
        if (item.sshAllowScp) details.push("SCP/SFTP enabled");
        if (Array.isArray(item.sshForwardTargets) && item.sshForwardTargets.length) {
          details.push(`Port forward: ${item.sshForwardTargets.join(", ")}`);
        }
        left.append(node("span", details.join(" · ")));
        if (item.sshCommand) {
          left.append(node("code", `$ ${item.sshCommand}`));
        } else {
          hasSSHProxyShell = true;
          left.append(node("span", "Command scope: interactive shell / multiple commands on this host"));
        }
      }
      const badgeText = item.kind === "ssh-proxy" ? (item.sshCommand ? "ssh exact" : "ssh shell") : item.identityType;
      const badgeClass = "badge" + (item.kind === "aws-sts" || item.awsMode === "sts" ? " green" : item.kind === "ssh-proxy" ? (item.sshCommand ? " green" : " amber") : "");
      const badge = node("span", badgeText, badgeClass);
      row.append(left, badge);
      list.append(row);
      if (item.kind === "aws-sts" || item.awsMode === "sts") hasSTS = true;
      else if (item.kind === "credentials") hasRawCred = true;
    }
    content.append(list);
    if (hasSSHProxy) {
      content.append(node("p", "Opened directly by your decrypting node with strict known_hosts host-key verification. Your SSH private key stays on your decrypting node, and revoking immediately kills active SSH connections.", "info-banner"));
    }
    if (hasSSHProxyShell) {
      content.append(node("p", "No single command was pinned: this client can run multiple commands or open an interactive shell on the named host until the lease expires or is revoked.", "warning"));
    }
    if (hasSTS) {
      content.append(node("p", "Temporary AWS STS credentials are minted inside your decrypting node. Your long-lived IAM secret key never leaves that node.", "info-banner"));
    }
    if (hasRawCred) {
      content.append(node("p", "Leased credentials remain reusable on your decrypting node for the duration above. Revoking stops further releases; tokens already exported to a tool cannot be retracted.", "warning"));
    }
  } else if (spec.kind === "wallet-connect") {
    const control = await work({action: "validate-wallet-control", data: new TextDecoder().decode(unb64(spec.payload))});
    selectedRequest.walletControl = control;
    content.append(node("h2", control.operation === "connect" ? "Connect wallet" : control.operation === "add" ? "Add a network" : "Switch network"));
    addFields(content, [
      {label: "Website", value: control.origin},
      {label: "Network", value: `${control.chain.chainName} · ${control.chain.chainId}`},
      {label: "Native currency", value: `${control.chain.nativeCurrency.symbol} · ${control.chain.nativeCurrency.decimals} decimals`},
      {label: "RPC endpoints", value: control.chain.rpcUrls.join("\n")},
      {label: "Block explorers", value: (control.chain.blockExplorerUrls || []).join("\n") || "None"},
    ]);
    if (control.chain.rpcUrls.some(u => u.startsWith("http:"))) content.append(node("p", "This network uses a local development RPC on the requesting device.", "warning"));
    content.append(node("p", "Connection shares your public address with this website. Every signature and transaction still requires a separate Vault approval.", "fine-print"));
    const choices = vault.identities.filter(i => i.type === "ethereum" && !i.threshold && (!control.identityId || i.id === control.identityId));
    if (!choices.length) throw new Error("Create or import an Ethereum identity before connecting");
    const label = node("label", "Ethereum identity");
    const select = node("select");
    select.id = "wallet-identity";
    label.htmlFor = select.id;
    for (const i of choices) {
      const option = node("option", `${i.name} · ${i.address}`);
      option.value = i.id;
      select.append(option);
    }
    content.append(label, select);
  } else if (spec.kind === "wallet-sign") {
    const raw = new TextDecoder().decode(unb64(spec.payload));
    const payload = JSON.parse(raw);
    const identity = vault.identities.find(i => i.id === payload.identityId && i.name === spec.identity && i.type === "ethereum");
    if (!identity) throw new Error("Wallet identity no longer exists");
    const permission = (vault.walletPermissions || []).find(p => p.deviceId === spec.deviceId && p.origin === payload.origin && p.identityId === identity.id && p.chains.includes(spec.network));
    if (!permission) throw new Error("This website is no longer connected to the requested identity and chain");
    const review = await work({action: "review-wallet", data: raw, name: spec.identity, key: identity.id, network: spec.network, publicKey: identity.publicKey});
    content.append(node("h2", review.title));
    addFields(content, review.fields);
    for (const warning of review.warnings) content.append(node("p", warning, "warning"));
    if (payload.method === "eth_sendTransaction" || payload.method === "eth_signTransaction") await walletContractReview(content, payload.data, generation);
    const details = node("details");
    details.append(node("summary", "Exact wallet request"), node("pre", raw));
    content.append(details);
  } else if (spec.kind === "keychain-import") {
    const intent = JSON.parse(new TextDecoder().decode(unb64(spec.payload)));
    content.append(node("h2", "Import a website password"));
    addFields(content, [
      {label: "Source", value: intent.source},
      {label: "Website", value: intent.origin},
      {label: "Account", value: intent.username || "One matching account"},
    ]);
    content.append(node("p", "Allow this device to read the selected login through macOS authorization or your exported file. You can review the account before it is saved.", "fine-print"));
  } else if (spec.kind === "import") {
    const box = JSON.parse(new TextDecoder().decode(unb64(spec.payload)));
    const record = await openEnvelope(root, `import:${device.id}`, box);
    if (generation !== epoch) throw new Error("Vault locked");
    const checked = await work({action: "validate", data: JSON.stringify(record)});
    if (checked.name !== spec.identity || checked.type !== spec.identityType) throw new Error("Imported identity does not match the request");
    selectedRequest.imported = checked;
    content.append(node("h2", checked.type === "fortitude" ? "Import Fortitude shielded wallet" : "Import credentials"));
    const importFields = [
      {label: "Identity", value: checked.name},
      {label: "Type", value: checked.type},
    ];
    if (checked.type === "fortitude") {
      const recv = checked.publicKey || "";
      importFields.push(
        {label: "Network", value: checked.network || "mainnet"},
        {label: "Display ID", value: checked.address || ""},
        {label: "Address SHA3-256", value: checked.addressHash || ""},
        {label: "Receiving address", value: recv.length > 44 ? recv.slice(0, 26) + "…" + recv.slice(-12) : recv},
      );
    } else {
      importFields.push({label: "Account", value: checked.address});
    }
    addFields(content, importFields);
    content.append(node("p", "Only encrypted data will be saved. Your existing local credentials will remain in place.", "fine-print"));
  } else if (spec.kind === "credentials" || spec.kind === "api" || spec.kind === "autofill") {
    const invocation = JSON.parse(new TextDecoder().decode(unb64(spec.payload)));
    content.append(node("h2", spec.kind === "autofill" ? "Autofill website" : spec.kind === "api" ? "Use provider API" : "Allow command access"));
    addFields(content, [
      {label: "Provider", value: invocation.provider},
      {label: "Identity", value: spec.identity || "Only matching identity"},
      {label: "Duration", value: formatDuration(spec.duration)},
    ]);
    if (spec.kind === "api") {
      addFields(content, [
        {label: "Method", value: invocation.method},
        {label: "Path", value: invocation.path},
        {label: "Body SHA-256", value: invocation.bodyHash},
      ]);
    }
    if (invocation.command) content.append(node("pre", JSON.stringify([invocation.command, ...invocation.arguments || []])));
    if (invocation.origin) {
      addFields(content, [
        {label: "Website", value: invocation.origin},
        {label: "Merchant", value: invocation.merchant || invocation.origin},
        {label: "Amount", value: invocation.amount ? `${invocation.amount} ${invocation.currency}` : "Not supplied — autofill only"},
      ]);
    }
    content.append(node("p", spec.kind === "credentials"
      ? "The command receives this credential and may retain it. Revocation stops further Vault access; it does not invalidate a copied provider token."
      : spec.kind === "autofill"
        ? "The selected website receives these values. Vault fills fields without submitting the form."
        : "The local device receives this credential to send the API request. A compromised device could retain it or use it elsewhere. Revocation stops further Vault access.", "warning"));
    if (invocation.profileHash) {
      const details = node("details");
      details.append(node("summary", "Installed provider profile"), node("code", invocation.profileHash));
      content.append(details);
    }
  } else if (spec.kind === "hyperliquid") {
    const matches = vault.identities.filter(i => i.name === spec.identity && i.type === "ethereum");
    if (matches.length !== 1) throw new Error("Select an existing Ethereum identity before reviewing");
    const raw = new TextDecoder().decode(unb64(spec.payload));
    const review = await work({action: "review-hyperliquid", data: raw, network: spec.network, publicKey: matches[0].publicKey});
    content.append(node("h2", review.title));
    addFields(content, review.fields);
    for (const warning of review.warnings) content.append(node("p", warning, "warning"));
    const details = node("details");
    details.append(node("summary", "Complete Hyperliquid request"), node("pre", raw));
    content.append(details);
  } else if (spec.kind === "ethereum") {
    const raw = new TextDecoder().decode(unb64(spec.payload));
    const review = await work({action: "review-ethereum", data: raw});
    content.append(node("h2", review.title));
    addFields(content, review.fields);
    const tx = JSON.parse(raw);
    if (tx.to && (tx.data || tx.input || "0x").length >= 10) {
      const callContainer = node("div");
      content.prepend(callContainer);
      try {
        const found = await verifiedABIs(tx.chainId, tx.to);
        if (generation !== epoch) throw new Error("Vault locked");
        let decoded = false;
        for (const contract of found.contracts) {
          try {
            const call = await work({action: "decode-abi", abi: JSON.stringify(contract.abi), data: tx.data || tx.input});
            addCall(callContainer, call);
            decoded = true;
            break;
          } catch {}
        }
        if (!decoded) callContainer.append(node("p", "This method could not be decoded with the available ABI.", "warning"));
        for (const warning of found.warnings) callContainer.append(node("p", warning, "warning"));
        const details = node("details");
        details.append(node("summary", "Contract details"));
        for (const contract of found.contracts) {
          const link = node("a", contract.name || contract.address);
          link.href = contract.source;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          const button = node("button", "Download ABI", "text-button");
          button.onclick = () => downloadABI(tx.chainId, contract);
          details.append(link, node("br"), button, node("br"));
        }
        content.append(details);
      } catch {
        callContainer.append(node("p", "Contract details are unavailable. Review the selector and full calldata before approving.", "warning"));
      }
    }
    for (const warning of review.warnings) content.append(node("p", warning, "warning"));
    const details = node("details");
    details.append(node("summary", "Raw transaction"), node("pre", raw));
    content.append(details);
  } else if (spec.kind === "bitcoin") {
    const identity = vault.identities.find(i => i.name === spec.identity && i.type === "bitcoin");
    const review = await work({action: "review-bitcoin", data: spec.payload, network: spec.network, publicKey: identity?.publicKey || ""});
    content.append(node("h2", review.title));
    addFields(content, review.fields);
    for (const warning of review.warnings) content.append(node("p", warning, "warning"));
  } else if (spec.kind === "fortitude-verify") {
    const identity = vault.identities.find(i => i.name === spec.identity && i.type === "fortitude");
    const review = await work({action: "review-fortitude-verify", data: new TextDecoder().decode(unb64(spec.payload)), name: spec.identity, publicKey: identity?.publicKey || ""});
    content.append(node("h2", review.title));
    addFields(content, review.fields);
    for (const warning of review.warnings) content.append(node("p", warning, "warning"));
  } else {
    content.append(node("h2", spec.kind === "create" ? "Create a new identity" : spec.renewOf ? "Renew access" : "Allow access"));
    const fields = [
      {label: "Identity", value: spec.identity},
      {label: "Type", value: spec.identityType},
    ];
    if (spec.identityType === "fortitude" && spec.network) fields.push({label: "Network", value: spec.network});
    fields.push({label: "Duration", value: formatDuration(spec.duration)});
    addFields(content, fields);
    if (spec.kind === "create" && spec.identityType === "fortitude") {
      content.append(node("p", "A fresh post-quantum shielded Fortitude wallet (Rescue-Prime spend key, ML-KEM-768 viewing key, and ML-DSA-65 identity key) will be generated in this browser. Only encrypted data is saved.", "fine-print"));
    }
  }

  $("approve-request").disabled = false;
  if (request.status === "pending" && !["create", "import", "lookup", "keychain-import", "wallet-connect"].includes(spec.kind)) {
    const agent = vault.devices.find(d => d.id === spec.agentId);
    let problem = "";
    let missingSingle = false;
    if (spec.kind === "bundle") {
      for (const item of spec.items) {
        const matches = matchBundleItem(item);
        if (!matches.length) {
          problem = `Import or create the ${item.identityType} identity “${item.identity || item.identityType}” before approving.`;
          break;
        }
        if (matches.length > 1) {
          problem = `More than one ${item.identityType} identity matches. Ask the client to specify the identity name.`;
          break;
        }
        if (matches[0].threshold) {
          problem = `Shared identity “${matches[0].name}” requires every delegated owner.`;
          break;
        }
      }
      if (!problem && (!agent || agent.role !== "agent")) problem = "Pair the requested signing device in Settings before approving.";
      if (!problem && !request.receiver) problem = "The signing device is not ready. Keep it running and reopen this request.";
    } else {
      const matches = vault.identities.filter(i => (!spec.identity || i.name === spec.identity) && i.type === spec.identityType && (spec.identityType !== "credentials" || i.network === spec.network));
      if (!matches.length) {
        missingSingle = true;
        problem = `Import or create the ${spec.identityType} identity “${spec.identity || "requested identity"}” before approving.`;
      } else if (matches.length > 1) {
        problem = "More than one identity matches. Ask the requesting device to select one by name.";
      } else if (matches[0].threshold) {
        problem = "Shared identities require every delegated owner. This preview cannot approve them yet.";
      } else if (!agent || (spec.managed && agent.role !== "agent")) {
        problem = "Pair the requested signing device in Settings before approving.";
      } else if (!request.receiver) {
        problem = "The signing device is not ready. Keep it running and reopen this request.";
      }
    }
    if (problem) {
      $("approve-request").disabled = true;
      const help = node("div", undefined, "warning review-problem");
      help.append(node("p", problem));
      if (missingSingle && ["ssh", "ethereum", "bitcoin", "fortitude"].includes(spec.identityType)) {
        const button = node("button", "Import existing key", "button outline small pill");
        button.onclick = () => {
          $("review-dialog").close();
          openIdentity("import");
          $("identity-name").value = spec.identity;
          $("identity-type").value = spec.identityType;
          updateType();
        };
        help.append(button);
      }
      content.append(help);
    }
  }
  if (generation !== epoch || !root) throw new Error("Vault locked; review cancelled");
  if (!$("review-dialog").open) $("review-dialog").showModal();
  } finally {
    reviewInFlight = false;
    if (triggerButton && originalLabel !== undefined) triggerButton.textContent = originalLabel;
  }
}

$("decline-request").onclick = () => action($("decline-request"), async () => {
  await api(`/requests/${selectedRequest.request.id}/${selectedRequest.request.status === "approved" ? "revoke" : "decline"}`, {});
  $("review-dialog").close();
  refreshRequests(true);
});

$("approve-request").onclick = () => action($("approve-request"), async () => {
  const {credential, verification} = await freshPasskey("approve:" + selectedRequest.spec.id);
  const prf = credential.getClientExtensionResults().prf?.results?.first;
  if (prf) new Uint8Array(prf).fill(0);
  const {request, spec, device} = selectedRequest;

  if (["create", "import", "lookup", "keychain-import", "wallet-connect"].includes(spec.kind)) {
    let result;
    if (spec.kind === "wallet-connect") {
      const control = selectedRequest.walletControl;
      if (!control) throw new Error("Review the wallet connection first");
      const identity = vault.identities.find(i => i.id === $("wallet-identity").value && i.type === "ethereum" && !i.threshold);
      if (!identity || (control.identityId && control.identityId !== identity.id)) throw new Error("Selected wallet identity does not match");
      const previous = (vault.walletPermissions || []).find(p => p.origin === control.origin && p.deviceId === spec.deviceId && p.identityId === identity.id);
      const now = new Date().toISOString();
      const permission = {
        id: b64url(crypto.getRandomValues(new Uint8Array(24))),
        deviceId: spec.deviceId,
        origin: control.origin,
        identityId: identity.id,
        identity: identity.name,
        address: identity.address,
        publicKey: identity.publicKey,
        chains: [...new Set([...(previous?.chains || []), control.chain.chainId])],
        createdAt: previous?.createdAt || now,
        lastUsedAt: now,
      };
      await save({...vault, walletPermissions: [...(vault.walletPermissions || []).filter(p => p.origin !== control.origin || p.deviceId !== spec.deviceId), permission]});
      result = {permission, control};
    } else if (spec.kind === "keychain-import") {
      result = {approved: true};
    } else if (spec.kind === "lookup") {
      result = vault.identities.filter(i => (!spec.identity || i.name === spec.identity) && (!spec.identityType || i.type === spec.identityType)).map(({secret, ...publicIdentity}) => publicIdentity);
    } else {
      if (spec.kind === "create" && vault.delegates.length && spec.identityType !== "ssh") throw new Error("Every delegated owner must join shared-key generation");
      if (vault.identities.some(i => i.name === spec.identity && i.type === spec.identityType)) throw new Error("This identity name already exists; choose a new name to preserve the existing identity");
      const identity = spec.kind === "import" ? selectedRequest.imported : await work({action: "generate", name: spec.identity, type: spec.identityType, network: spec.network || ""});
      if (!identity) throw new Error("Review the identity before importing");
      if (spec.kind === "create" && spec.identityType === "fortitude" && !isCanonicalShieldedFortitude(identity)) {
        throw new Error("Reload Vault before approving a Fortitude shielded wallet creation");
      }
      await save({...vault, identities: [...vault.identities, identity]});
      const {secret, ...publicIdentity} = identity;
      result = publicIdentity;
    }
    const response = await sign(root, "response", {
      requestId: spec.id,
      requestHash: await digest(unb64(request.signed.payload)),
      result: b64(bytes(JSON.stringify(result))),
      expiresAt: new Date(Date.now() + 120000).toISOString(),
    });
    await api(`/requests/${spec.id}/complete`, {response, verification, vaultVersion: version});
  } else if (spec.kind === "bundle") {
    const agent = vault.devices.find(d => d.id === spec.agentId);
    if (!agent || agent.role !== "agent" || !request.receiver) throw new Error("The signing device is not ready or is not pinned");
    const receiver = await verify(agent.publicKey, "receiver", request.receiver);
    const requestHash = await digest(unb64(request.signed.payload));
    if (receiver.requestId !== spec.id || receiver.requestHash !== requestHash || Date.parse(receiver.expiresAt) <= Date.now()) {
      throw new Error("Device receiver expired or does not match this request");
    }
    const approvalItems = [];
    const authorizedItems = [];
    for (const item of spec.items) {
      const matches = matchBundleItem(item);
      if (matches.length !== 1) throw new Error(`Could not resolve unique identity for ${item.identity || item.identityType}`);
      const id = matches[0];
      if (id.threshold) throw new Error(`Identity ${id.name} requires every delegated owner`);
      approvalItems.push({
        kind: item.kind,
        identity: id.name,
        identityId: id.id,
        identityType: id.type,
        network: item.network || id.network || "",
        publicKey: id.publicKey || "",
        secret: id.secret,
        awsMode: item.awsMode || "",
        roleArn: item.roleArn || "",
        roleSession: item.roleSession || "",
        externalId: item.externalId || "",
        sshHost: item.sshHost || "",
        sshPort: item.sshPort || 0,
        sshUser: item.sshUser || "",
        sshCommand: item.sshCommand || "",
        proxyJump: item.proxyJump || "",
        useSshConfig: !!item.useSshConfig,
        sshAllowScp: !!item.sshAllowScp,
        sshForwardTargets: Array.isArray(item.sshForwardTargets) ? item.sshForwardTargets : [],
      });
      authorizedItems.push({
        kind: item.kind,
        identity: id.name,
        identityId: id.id,
        identityType: id.type,
        network: item.network || id.network || "",
        publicKey: id.publicKey || "",
        awsMode: item.awsMode || "",
        roleArn: item.roleArn || "",
        sshHost: item.sshHost || "",
        sshPort: item.sshPort || 0,
        sshUser: item.sshUser || "",
        sshCommand: item.sshCommand || "",
        proxyJump: item.proxyJump || "",
        useSshConfig: !!item.useSshConfig,
        sshAllowScp: !!item.sshAllowScp,
        sshForwardTargets: Array.isArray(item.sshForwardTargets) ? item.sshForwardTargets : [],
      });
    }
    const receiverHash = await digest(unb64(request.receiver.payload));
    const expiresAt = new Date(Math.min(Date.now() + spec.duration * 1000, Date.parse(receiver.expiresAt))).toISOString();
    const approval = await sign(root, "approval", {
      requestId: spec.id,
      requestHash,
      receiverHash,
      identityId: "bundle",
      identityType: "bundle",
      publicKey: "",
      items: approvalItems,
      expiresAt,
      requesterPublic: device.publicKey,
    });
    const authorization = await sign(root, "authorization", {
      requestId: spec.id,
      requestHash,
      receiverHash,
      agentPublic: agent.publicKey,
      publicKey: authorizedItems.find(x => x.kind === "ssh")?.publicKey || "",
      items: authorizedItems,
      expiresAt,
    });
    const box = await envelope(receiver.publicKey, `approval:${spec.id}`, approval);
    await api(`/requests/${spec.id}/approve`, {box, verification, authorization, vaultVersion: version});
  } else {
    const matches = vault.identities.filter(i => (!spec.identity || i.name === spec.identity) && i.type === spec.identityType && (spec.identityType !== "credentials" || i.network === spec.network));
    if (matches.length > 1) throw new Error("More than one identity matches; request one by name");
    const identity = matches[0];
    if (!identity) throw new Error("The selected identity does not exist");
    if (identity.threshold) throw new Error("This identity requires every delegated owner");
    if (spec.kind === "wallet-sign") {
      const raw = new TextDecoder().decode(unb64(spec.payload));
      const payload = JSON.parse(raw);
      if (!(vault.walletPermissions || []).some(p => p.deviceId === spec.deviceId && p.origin === payload.origin && p.identityId === identity.id && p.chains.includes(spec.network))) {
        throw new Error("Website permission was revoked");
      }
      await work({action: "review-wallet", data: raw, name: spec.identity, key: identity.id, network: spec.network, publicKey: identity.publicKey});
    }
    if (spec.kind === "hyperliquid") {
      await work({action: "review-hyperliquid", data: new TextDecoder().decode(unb64(spec.payload)), network: spec.network, publicKey: identity.publicKey});
    }
    if (spec.kind === "fortitude-verify") {
      await work({action: "review-fortitude-verify", data: new TextDecoder().decode(unb64(spec.payload)), name: spec.identity, publicKey: identity.publicKey});
    }
    const agent = vault.devices.find(d => d.id === spec.agentId);
    if (!agent || (spec.managed && agent.role !== "agent") || !request.receiver) throw new Error("The signing device is not ready or is not pinned");
    const receiver = await verify(agent.publicKey, "receiver", request.receiver);
    const requestHash = await digest(unb64(request.signed.payload));
    if (receiver.requestId !== spec.id || receiver.requestHash !== requestHash || Date.parse(receiver.expiresAt) <= Date.now()) {
      throw new Error("Device receiver expired or does not match this request");
    }
    const receiverHash = await digest(unb64(request.receiver.payload));
    const expiresAt = new Date(Math.min(Date.now() + spec.duration * 1000, Date.parse(receiver.expiresAt))).toISOString();
    const approval = await sign(root, "approval", {
      requestId: spec.id,
      requestHash,
      receiverHash,
      identityId: identity.id,
      identityType: identity.type,
      publicKey: identity.publicKey,
      secret: identity.secret,
      expiresAt,
      requesterPublic: device.publicKey,
    });
    const authorization = await sign(root, "authorization", {
      requestId: spec.id,
      requestHash,
      receiverHash,
      agentPublic: agent.publicKey,
      publicKey: identity.publicKey,
      expiresAt,
    });
    const box = await envelope(receiver.publicKey, `approval:${spec.id}`, approval);
    await api(`/requests/${spec.id}/approve`, {box, verification, authorization, vaultVersion: version});
  }
  $("review-dialog").close();
  toast("Request approved");
  refreshRequests(true);
});

$("pair-code").addEventListener("input", () => {
  const preview = $("pair-preview");
  preview.replaceChildren();
  try {
    const input = JSON.parse(new TextDecoder().decode(unb64($("pair-code").value.trim())));
    const d = input.device;
    preview.append(node("p", `${d.name} · ${d.role === "agent" ? "Decrypting / signing node" : "Requesting client"}`), node("code", input.fingerprint));
    if (d.role === "agent") {
      preview.append(node("p", "This device will receive private keys when you approve signing or MCP access. Only connect a machine you control.", "warning"));
    }
  } catch {}
});

$("pair-form").onsubmit = event => {
  event.preventDefault();
  action(event.submitter, async () => {
    const input = JSON.parse(new TextDecoder().decode(unb64($("pair-code").value.trim())));
    if (input.version !== 1 || !input.device || !input.secret) throw new Error("Invalid pairing code");
    const device = input.device;
    if (!["client", "agent"].includes(device.role)) throw new Error("Invalid device role");
    if (await digest(unb64(device.publicKey)) !== input.fingerprint) throw new Error("Pairing code fingerprint mismatch");
    const {verification} = await freshPasskey("pair:" + device.id);
    const pairing = {deviceId: device.id, ownerId: session.userId, ownerPublic: root.signingPublic, ownerBoxPublic: root.boxPublic};
    const payload = bytes(JSON.stringify(pairing));
    const prefix = bytes("grexie-vault/pair/v1\0");
    const message = new Uint8Array(prefix.length + payload.length);
    message.set(prefix);
    message.set(payload, prefix.length);
    const key = await crypto.subtle.importKey("raw", unb64(input.secret), {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
    pairing.mac = b64(await crypto.subtle.sign("HMAC", key, message));
    const box = await envelope(device.boxPublic, `pair:${device.id}`, pairing);
    await api("/devices/pair", {deviceId: device.id, pairingHash: await digest(unb64(input.secret)), box, verification});
    await save({...vault, devices: [...vault.devices.filter(d => d.id !== device.id), device]});
    $("pair-code").value = "";
    $("pair-preview").replaceChildren();
    toast("Device paired and pinned");
    refreshSettingsMeta();
  });
};

$("add-owner").onclick = () => toast("Owner invitations will be available with the shared-key ceremony.");

const serviceWorker = "serviceWorker" in navigator ? navigator.serviceWorker.register("/sw.js") : null;
$("notifications").onclick = () => action($("notifications"), async () => {
  if (!serviceWorker || !("PushManager" in window)) throw new Error("Install Vault on your Home Screen to receive notifications on this device");
  const permission = await Notification.requestPermission();
  if (permission !== "granted") throw new Error("Notifications were not permitted. You can enable them in device settings.");
  await serviceWorker;
  const registration = await navigator.serviceWorker.ready;
  const config = await api("/push/key");
  const subscription = await registration.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: unb64(config.publicKey)});
  await api("/push/subscribe", subscription.toJSON());
  toast("Notifications enabled on this device");
});

try {
  session = await api("/session");
  show("unlock-view");
  await rehydrate();
} catch {
  show("auth-view");
}
if (location.hash) selectTab(location.hash.slice(1));
setInterval(() => { if (root && !$("requests-panel").hidden) refreshRequests(); }, 2000);
setInterval(() => { if (root) updateRequestCountdowns(); }, 1000);
document.addEventListener("visibilitychange", () => {
  if (document.hidden && $("export-dialog")?.open && !exportCeremonyInFlight && activeExportURLs.size === 0) {
    $("export-dialog").close();
  }
  if (!document.hidden && root) updateRequestCountdowns();
});
window.addEventListener("pagehide", () => {
  clearExportDialog();
});
