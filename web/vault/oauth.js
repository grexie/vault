import {optionsFromJSON, publicCredential} from "/passkey.js";
import {unb64, b64url, open, seal, prfKey, sign} from "/crypto.js";

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const oauth = {
  clientId: params.get("client_id") || "",
  redirectUri: params.get("redirect_uri") || "",
  state: params.get("state") || "",
  codeChallenge: params.get("code_challenge") || "",
  codeChallengeMethod: params.get("code_challenge_method") || "S256",
  scope: params.get("scope") || "",
};

let session, root, vault, clientMeta = {clientName: "", online: []};
let toastTimer;

const SCOPE_LABELS = {
  "vault:read": {title: "Read public identity catalog", desc: "See identity names, types, and public keys (never private keys)."},
  "vault:request": {title: "Request passkey-approved leases", desc: "Submit grouped or single-key access requests for your passkey approval."},
  "vault:renew": {title: "Request lease renewals", desc: "Ask to extend active credential leases with fresh passkey approval."},
};

function toast(message, error = false) {
  const el = $("toast");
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
    toast(e.message || "Authorization failed", true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const r = await fetch("/api/v1" + path, {
    method,
    headers: {"Content-Type": "application/json"},
    credentials: "same-origin",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || "Request failed");
  return data;
}

function show(view) {
  for (const id of ["oauth-error-view", "oauth-login-view", "oauth-unlock-view", "oauth-consent-view"]) {
    $(id).hidden = id !== view;
  }
}

function node(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}

function cacheName() { return "grexie-vault/unlock/v1/" + session.userId; }

async function rehydrate() {
  const text = localStorage.getItem(cacheName());
  if (!text) return false;
  try {
    const saved = JSON.parse(text);
    if (Date.parse(saved.expiresAt) <= Date.now()) return false;
    const wrapping = await api("/session/wrapping-key", {});
    if (wrapping.context !== saved.context) return false;
    const key = unb64(wrapping.key);
    try {
      root = await open(key, saved.context, saved.box);
    } finally {
      key.fill(0);
    }
    await loadVaultAndConsent();
    return true;
  } catch {
    root = null;
    return false;
  }
}

async function unlockWith(credential) {
  const prf = credential.getClientExtensionResults().prf?.results?.first;
  const key = await prfKey(prf, session.userId, credential.id);
  const record = await api("/vault");
  if (!record.vault) throw new Error("Open Grexie Vault first to initialize your vault");
  try {
    if (record.vault.credential !== credential.id) throw new Error("This vault is encrypted for a different passkey");
    root = await open(key, `grexie-vault/root/v1:${session.userId}:${credential.id}`, record.vault.wrappedKey);
  } finally {
    key.fill(0);
    if (prf) new Uint8Array(prf).fill(0);
  }
  const wrapping = await api("/session/wrapping-key", {});
  const wkey = unb64(wrapping.key);
  try {
    const box = await seal(wkey, wrapping.context, root);
    localStorage.setItem(cacheName(), JSON.stringify({context: wrapping.context, box, expiresAt: wrapping.expiresAt}));
  } finally {
    wkey.fill(0);
  }
  await loadVaultAndConsent();
}

async function freshPasskey(purpose) {
  const start = await api("/auth/unlock/begin", {purpose});
  const credential = await navigator.credentials.get({publicKey: optionsFromJSON(start.options)});
  const result = await api("/auth/unlock/finish", {
    ceremony: start.ceremony,
    credential: publicCredential(credential, start.options),
  });
  return {credential, verification: result.verification};
}

async function loadVaultAndConsent() {
  const record = await api("/vault");
  if (!record.vault) throw new Error("Initialize your vault in /app before connecting an MCP client");
  const key = unb64(root.key);
  try {
    vault = await open(key, `grexie-vault/data/v1:${session.userId}:${record.version}`, record.vault.data);
  } finally {
    key.fill(0);
  }
  clientMeta = await api("/oauth/client-info", {clientId: oauth.clientId, redirectUri: oauth.redirectUri});
  renderConsent();
  show("oauth-consent-view");
}

function renderConsent() {
  const displayName = clientMeta.clientName || oauth.clientId || "MCP Client";
  $("oauth-client-name").textContent = displayName;
  try {
    const u = new URL(oauth.redirectUri);
    $("oauth-redirect-host").textContent = u.origin !== "null" ? u.origin + u.pathname : oauth.redirectUri;
  } catch {
    $("oauth-redirect-host").textContent = oauth.redirectUri;
  }

  const onlineIds = new Set((clientMeta.online || []).map(a => a.agentId));
  const agents = (vault.devices || []).filter(d => d.role === "agent");
  const picker = $("oauth-agent-list");
  picker.replaceChildren();
  $("oauth-no-agents").hidden = agents.length > 0;
  $("oauth-approve").disabled = agents.length === 0;

  agents.forEach((agent, idx) => {
    const isOnline = onlineIds.has(agent.id);
    const label = node("label", undefined, "agent-option");
    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "agentId";
    radio.value = agent.id;
    if (idx === 0 || (isOnline && !agents.slice(0, idx).some(a => onlineIds.has(a.id)))) {
      radio.checked = true;
    }
    const meta = node("div", undefined, "agent-option-meta");
    const status = node("span", isOnline ? "Online and ready for MCP" : "Offline — start vault agent serve");
    status.prepend(node("span", undefined, "status-dot" + (isOnline ? " online" : "")));
    meta.append(node("strong", agent.name), status);
    label.append(radio, meta);
    picker.append(label);
  });

  const requested = oauth.scope.split(/\s+/).filter(s => s in SCOPE_LABELS);
  const activeScopes = requested.length ? requested : Object.keys(SCOPE_LABELS);
  const scopeList = $("oauth-scope-list");
  scopeList.replaceChildren();
  for (const [scope, info] of Object.entries(SCOPE_LABELS)) {
    const row = node("label", undefined, "scope-row");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.value = scope;
    cb.checked = activeScopes.includes(scope);
    const text = node("div");
    text.append(node("strong", info.title), node("span", info.desc));
    row.append(cb, text);
    scopeList.append(row);
  }
}

$("oauth-login").onclick = () => action($("oauth-login"), async () => {
  const start = await api("/auth/login/begin", {});
  const credential = await navigator.credentials.get({publicKey: optionsFromJSON(start.options)});
  await api("/auth/login/finish", {ceremony: start.ceremony, credential: publicCredential(credential, start.options)});
  session = await api("/session");
  show("oauth-unlock-view");
  await unlockWith(credential);
});

$("oauth-unlock").onclick = () => action($("oauth-unlock"), async () => {
  const {credential} = await freshPasskey("");
  await unlockWith(credential);
});

$("oauth-cancel").onclick = () => {
  try {
    const u = new URL(oauth.redirectUri);
    u.searchParams.set("error", "access_denied");
    if (oauth.state) u.searchParams.set("state", oauth.state);
    location.href = u.toString();
  } catch {
    location.href = "/app/";
  }
};

$("oauth-approve").onclick = () => action($("oauth-approve"), async () => {
  const selectedAgent = document.querySelector('input[name="agentId"]:checked')?.value;
  if (!selectedAgent) throw new Error("Select a decrypting node");
  const scopes = [...document.querySelectorAll('#oauth-scope-list input[type="checkbox"]:checked')].map(el => el.value);
  if (!scopes.length) throw new Error("Select at least one permission");

  const tokenId = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const {credential, verification} = await freshPasskey("mcp-oauth:" + tokenId);
  const prf = credential.getClientExtensionResults().prf?.results?.first;
  if (prf) new Uint8Array(prf).fill(0);

  const clientName = clientMeta.clientName || oauth.clientId || "MCP Client";
  const agentObj = (vault.devices || []).find(d => d.id === selectedAgent);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000);
  const grant = await sign(root, "mcp-grant", {
    tokenId,
    ownerId: session.userId,
    clientId: oauth.clientId,
    clientName,
    agentId: selectedAgent,
    agentPublic: agentObj?.publicKey || "",
    agentBoxPublic: agentObj?.boxPublic || "",
    scopes,
    issuedAt: now.toISOString(),
    expiresAt: expiresAt.toISOString(),
  });

  const result = await api("/oauth/authorize/finish", {
    clientId: oauth.clientId,
    clientName,
    redirectUri: oauth.redirectUri,
    state: oauth.state,
    codeChallenge: oauth.codeChallenge,
    codeChallengeMethod: oauth.codeChallengeMethod || "S256",
    agentId: selectedAgent,
    tokenId,
    scopes,
    grant,
    verification,
  });
  location.href = result.redirectUrl;
});

async function init() {
  if (!oauth.redirectUri || !oauth.codeChallenge) {
    $("oauth-error-message").textContent = "Missing required OAuth 2.1 PKCE parameters (redirect_uri and code_challenge).";
    show("oauth-error-view");
    return;
  }
  try {
    session = await api("/session");
    show("oauth-unlock-view");
    await rehydrate();
  } catch {
    show("oauth-login-view");
  }
}

init();
