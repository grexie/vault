// Client-side helpers for Fortitude wallet classification, non-destructive request diffing,
// and Mobile-Safari-safe local per-record export. Private material stays strictly in browser
// memory on the owner's device; nothing here sends secrets to servers, logs, or clipboard.

const LEGACY_PUBKEY_HEX_LEN = 3904; // 1952-byte ML-DSA-65 public key hex
const SHIELDED_ADDR_LEN = 1629; // "forts1:" + 1622-char base64url_nopad(1216)

export function classifyFortitudeRecord(identity) {
  if (!identity || identity.type !== "fortitude") return "unknown";
  const pk = typeof identity.publicKey === "string" ? identity.publicKey : "";
  if (pk.startsWith("forts1:") && pk.length === SHIELDED_ADDR_LEN) {
    return "shielded";
  }
  if (pk.length === LEGACY_PUBKEY_HEX_LEN && /^[0-9a-f]+$/.test(pk)) {
    return "legacy-signing";
  }
  return "unknown";
}

export function isCanonicalShieldedFortitude(identity) {
  return classifyFortitudeRecord(identity) === "shielded";
}

export function fortitudeSlug(name) {
  return String(name || "fortitude")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-|-$/g, "") || "fortitude";
}

export function fortitudeExportFilename(identity, mode) {
  const kind = classifyFortitudeRecord(identity);
  const safeName = fortitudeSlug(identity?.name);
  const kindTag = kind === "legacy-signing" ? "legacy-signing" : kind === "shielded" ? "shielded" : "wallet";
  if (mode === "encrypted") {
    return `${safeName}-fortitude-${kindTag}-encrypted.vault.json`;
  }
  return `${safeName}-fortitude-${kindTag}-recovery.json`;
}

export function requestsFingerprint(requests) {
  if (!Array.isArray(requests)) return "";
  return requests
    .map((r) => `${r?.id || ""}:${r?.status || ""}:${r?.receiver ? 1 : 0}:${r?.expiresAt || ""}`)
    .join("|");
}

export function isUserCancelledError(error) {
  if (!error) return false;
  const name = String(error.name || "");
  return name === "AbortError" || name === "NotAllowedError";
}

// Prepares a local file download / iOS Share Sheet descriptor without revoking the blob URL
// prematurely (caller tracks and revokes URLs on dialog close, lock, pagehide, or clear timer).
export function prepareLocalFile({
  filename,
  text,
  mime = "application/json",
  urlApi = globalThis.URL,
  FileCtor = globalThis.File,
  BlobCtor = globalThis.Blob,
  nav = globalThis.navigator,
  trackUrl = () => {},
}) {
  const blob = new BlobCtor([text], {type: mime});
  const blobUrl = urlApi.createObjectURL(blob);
  trackUrl(blobUrl);
  let file = null;
  let canShare = false;
  if (typeof FileCtor === "function") {
    try {
      file = new FileCtor([text], filename, {type: mime});
      canShare = typeof nav?.share === "function" &&
        typeof nav?.canShare === "function" &&
        Boolean(nav.canShare({files: [file]}));
    } catch {
      file = null;
      canShare = false;
    }
  }
  return {filename, blobUrl, file, canShare};
}

// Triggers an attached <a download> click compatible with desktop browsers and iOS Safari.
// Never revokes the blob URL immediately so Safari finishes reading it.
export function triggerDownloadLink({blobUrl, filename, doc = globalThis.document}) {
  const a = doc.createElement("a");
  a.href = blobUrl;
  a.download = filename;
  a.rel = "noopener";
  a.style.display = "none";
  doc.body.append(a);
  try {
    a.click();
  } finally {
    a.remove();
  }
}

export async function shareLocalFile({file, filename, nav = globalThis.navigator}) {
  if (!file || typeof nav?.share !== "function") {
    throw new Error("Share Sheet is unavailable on this browser; use Download file instead");
  }
  try {
    await nav.share({files: [file], title: filename});
    return {shared: true, cancelled: false};
  } catch (err) {
    if (isUserCancelledError(err)) {
      return {shared: false, cancelled: true};
    }
    throw err;
  }
}

export function validateEncryptedExportPassword(password, confirm) {
  if (typeof password !== "string" || [...password].length < 12) {
    throw new Error("Choose an export password of at least 12 characters");
  }
  if (new TextEncoder().encode(password).byteLength > 1024) {
    throw new Error("Export password exceeds maximum length");
  }
  if (password !== confirm) {
    throw new Error("The export passwords do not match");
  }
}

// Encapsulates passkey-gated, stale-session-safe local export logic for both canonical shielded
// and legacy signing-only Fortitude records. Never accesses navigator.clipboard or sends secrets
// to any API.
export function createFortitudeExporter({
  freshPasskey,
  verifyWithServer,
  work,
  isSessionFresh,
  prepareFile = prepareLocalFile,
}) {
  async function verifyFreshExport(identity, guardToken) {
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
    const {credential, verification} = await freshPasskey("export:" + identity.id);
    const prf = credential?.getClientExtensionResults?.()?.prf?.results?.first;
    if (prf) new Uint8Array(prf).fill(0);
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
    await verifyWithServer(identity.id, verification);
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
  }

  async function buildEncryptedExport(identity, password, confirm, guardToken) {
    validateEncryptedExportPassword(password, confirm);
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
    // Validate single record locally before encrypting it inside the browser WASM worker.
    await work({action: "validate", data: JSON.stringify(identity)});
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
    const encrypted = await work({
      action: "backup-encrypt",
      password,
      data: JSON.stringify({version: 1, identities: [identity]}),
    });
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
    const filename = fortitudeExportFilename(identity, "encrypted");
    return prepareFile({filename, text: encrypted, mime: "application/json"});
  }

  async function buildInteroperableExport(identity, acknowledged, guardToken) {
    if (!acknowledged) {
      throw new Error("Acknowledge the unencrypted private key warning before exporting");
    }
    // Second fresh passkey verification immediately before emitting interoperable plaintext recovery JSON.
    await verifyFreshExport(identity, guardToken);
    const built = await work({
      action: "build-fortitude-export",
      data: JSON.stringify(identity),
    });
    if (!isSessionFresh(guardToken)) {
      throw new Error("Session changed; export cancelled");
    }
    const filename = fortitudeExportFilename(identity, "recovery");
    return {
      walletKind: built.walletKind,
      prepared: prepareFile({filename, text: built.json, mime: "application/json"}),
    };
  }

  return {
    verifyFreshExport,
    buildEncryptedExport,
    buildInteroperableExport,
  };
}
