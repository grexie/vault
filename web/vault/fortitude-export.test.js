import assert from "node:assert/strict";
import test from "node:test";
import {
  classifyFortitudeRecord,
  isCanonicalShieldedFortitude,
  fortitudeExportFilename,
  requestsFingerprint,
  isUserCancelledError,
  prepareLocalFile,
  triggerDownloadLink,
  shareLocalFile,
  validateEncryptedExportPassword,
  createFortitudeExporter,
} from "./fortitude-export.js";

const SYNTH_SHIELDED = {
  id: "synth-shielded-1",
  name: "Synthetic Shielded Treasury",
  type: "fortitude",
  network: "mainnet",
  publicKey: "forts1:" + "a".repeat(1622),
  address: "fort1" + "q".repeat(58),
  addressHash: "b".repeat(64),
};

const SYNTH_LEGACY = {
  id: "synth-legacy-1",
  name: "Synthetic Legacy Signing",
  type: "fortitude",
  network: "mainnet",
  publicKey: "c".repeat(3904),
  address: "fort1" + "p".repeat(58),
};

test("classifies canonical shielded vs legacy signing-only records", () => {
  assert.equal(classifyFortitudeRecord(SYNTH_SHIELDED), "shielded");
  assert.equal(isCanonicalShieldedFortitude(SYNTH_SHIELDED), true);

  assert.equal(classifyFortitudeRecord(SYNTH_LEGACY), "legacy-signing");
  assert.equal(isCanonicalShieldedFortitude(SYNTH_LEGACY), false);

  assert.equal(classifyFortitudeRecord({type: "fortitude", publicKey: "forts1:short"}), "unknown");
  assert.equal(classifyFortitudeRecord({type: "ethereum", publicKey: "04aa"}), "unknown");
});

test("generates distinct safe export filenames by wallet kind and mode", () => {
  assert.equal(
    fortitudeExportFilename(SYNTH_SHIELDED, "encrypted"),
    "synthetic-shielded-treasury-fortitude-shielded-encrypted.vault.json",
  );
  assert.equal(
    fortitudeExportFilename(SYNTH_SHIELDED, "recovery"),
    "synthetic-shielded-treasury-fortitude-shielded-recovery.json",
  );
  assert.equal(
    fortitudeExportFilename(SYNTH_LEGACY, "encrypted"),
    "synthetic-legacy-signing-fortitude-legacy-signing-encrypted.vault.json",
  );
  assert.equal(
    fortitudeExportFilename(SYNTH_LEGACY, "recovery"),
    "synthetic-legacy-signing-fortitude-legacy-signing-recovery.json",
  );
});

test("validates encrypted export passphrase strength and confirmation", () => {
  assert.throws(() => validateEncryptedExportPassword("short", "short"), /at least 12/);
  assert.throws(() => validateEncryptedExportPassword("valid-long-password-1", "mismatch-password-2"), /do not match/);
  assert.throws(() => validateEncryptedExportPassword("x".repeat(1025), "x".repeat(1025)), /maximum length/);
  assert.doesNotThrow(() => validateEncryptedExportPassword("synthetic-passphrase-123", "synthetic-passphrase-123"));
});

test("requestsFingerprint stays stable across countdown ticks and changes on state change", () => {
  const base = [{id: "r1", status: "pending", receiver: {p: 1}, expiresAt: "2026-12-21T17:00:00Z"}];
  const same = [{id: "r1", status: "pending", receiver: {p: 1}, expiresAt: "2026-12-21T17:00:00Z"}];
  const approved = [{id: "r1", status: "approved", receiver: {p: 1}, expiresAt: "2026-12-21T17:00:00Z"}];
  const added = [...base, {id: "r2", status: "pending", receiver: null, expiresAt: "2026-12-21T17:01:00Z"}];
  assert.equal(requestsFingerprint(base), requestsFingerprint(same));
  assert.notEqual(requestsFingerprint(base), requestsFingerprint(approved));
  assert.notEqual(requestsFingerprint(base), requestsFingerprint(added));
});

test("exporter enforces fresh passkey, stale-session abort, cancellation, and zero clipboard use", async () => {
  let epoch = 1;
  const verifyCalls = [];
  const workCalls = [];
  const trackedUrls = [];
  let clipboardTouched = false;
  const origClipboard = globalThis.navigator?.clipboard;
  const fakeNav = {
    clipboard: {
      writeText: async () => { clipboardTouched = true; },
    },
    canShare: () => true,
    share: async () => {},
  };

  let passkeyBehavior = "ok";
  const exporter = createFortitudeExporter({
    freshPasskey: async (purpose) => {
      if (passkeyBehavior === "cancel") {
        const err = new Error("The operation either timed out or was not allowed.");
        err.name = "NotAllowedError";
        throw err;
      }
      if (passkeyBehavior === "stale-during-passkey") {
        epoch++;
      }
      return {
        credential: {getClientExtensionResults: () => ({prf: {results: {first: new Uint8Array([1, 2, 3]).buffer}}})},
        verification: {purpose},
      };
    },
    verifyWithServer: async (id, verification) => {
      verifyCalls.push({id, purpose: verification.purpose});
      if (passkeyBehavior === "reject-server") {
        throw new Error("Verification rejected");
      }
    },
    work: async (msg) => {
      workCalls.push(msg.action);
      if (msg.action === "validate") return true;
      if (msg.action === "backup-encrypt") return JSON.stringify({format: "grexie-vault-identities", ciphertext: "fake"});
      if (msg.action === "build-fortitude-export") {
        const parsed = JSON.parse(msg.data);
        const kind = classifyFortitudeRecord(parsed);
        return {walletKind: kind, json: JSON.stringify({format: "fortitude-vault-recovery-v1", walletKind: kind})};
      }
      throw new Error("unexpected action");
    },
    isSessionFresh: (tok) => tok.epoch === epoch,
    prepareFile: (opts) => prepareLocalFile({
      ...opts,
      nav: fakeNav,
      urlApi: {createObjectURL: () => `blob:test/${trackedUrls.length + 1}`},
      trackUrl: (u) => trackedUrls.push(u),
    }),
  });

  // 1. User cancellation on passkey prompt
  passkeyBehavior = "cancel";
  await assert.rejects(() => exporter.verifyFreshExport(SYNTH_SHIELDED, {epoch}), (e) => e.name === "NotAllowedError");
  assert.equal(verifyCalls.length, 0);

  // 2. Stale session / epoch change mid-passkey aborts before server call
  passkeyBehavior = "stale-during-passkey";
  const staleTok = {epoch};
  await assert.rejects(() => exporter.verifyFreshExport(SYNTH_SHIELDED, staleTok), /Session changed/);
  assert.equal(verifyCalls.length, 0);

  // 3. Server 401/403 rejection fails closed
  passkeyBehavior = "reject-server";
  await assert.rejects(() => exporter.verifyFreshExport(SYNTH_SHIELDED, {epoch}), /Verification rejected/);

  // 4. Encrypted export validates locally, encrypts locally, tracks blob URL, never touches clipboard
  passkeyBehavior = "ok";
  const tok = {epoch};
  const enc = await exporter.buildEncryptedExport(SYNTH_LEGACY, "synthetic-passphrase-123", "synthetic-passphrase-123", tok);
  assert.equal(enc.blobUrl, "blob:test/1");
  assert.equal(enc.canShare, true);
  assert.deepEqual(workCalls.slice(-2), ["validate", "backup-encrypt"]);
  assert.equal(clipboardTouched, false);

  // 5. Interoperable unencrypted export requires explicit warning acknowledgement
  await assert.rejects(() => exporter.buildInteroperableExport(SYNTH_LEGACY, false, tok), /Acknowledge/);
  const beforeVerifies = verifyCalls.length;
  const rawLeg = await exporter.buildInteroperableExport(SYNTH_LEGACY, true, tok);
  assert.equal(verifyCalls.length, beforeVerifies + 1, "interoperable export must require a fresh passkey verification");
  assert.equal(rawLeg.walletKind, "legacy-signing");
  assert.equal(rawLeg.prepared.filename, "synthetic-legacy-signing-fortitude-legacy-signing-recovery.json");

  const rawShield = await exporter.buildInteroperableExport(SYNTH_SHIELDED, true, tok);
  assert.equal(rawShield.walletKind, "shielded");
  assert.equal(rawShield.prepared.filename, "synthetic-shielded-treasury-fortitude-shielded-recovery.json");
  assert.equal(clipboardTouched, false);
  assert.equal(globalThis.navigator?.clipboard, origClipboard);
});

test("Mobile Safari download link attaches, clicks, removes, and Share Sheet handles cancel gracefully", async () => {
  const events = [];
  const fakeAnchor = {
    href: "",
    download: "",
    rel: "",
    style: {},
    click() { events.push("click"); },
    remove() { events.push("remove"); },
  };
  const fakeDoc = {
    createElement: (tag) => {
      assert.equal(tag, "a");
      events.push("create");
      return fakeAnchor;
    },
    body: {
      append(el) {
        assert.equal(el, fakeAnchor);
        events.push("append");
      },
    },
  };
  triggerDownloadLink({blobUrl: "blob:test/42", filename: "test.json", doc: fakeDoc});
  assert.deepEqual(events, ["create", "append", "click", "remove"]);
  assert.equal(fakeAnchor.href, "blob:test/42");
  assert.equal(fakeAnchor.download, "test.json");

  const cancelNav = {
    share: async () => {
      const err = new Error("Share cancelled");
      err.name = "AbortError";
      throw err;
    },
  };
  const resCancel = await shareLocalFile({file: {name: "test.json"}, filename: "test.json", nav: cancelNav});
  assert.deepEqual(resCancel, {shared: false, cancelled: true});

  const okNav = {share: async () => {}};
  const resOk = await shareLocalFile({file: {name: "test.json"}, filename: "test.json", nav: okNav});
  assert.deepEqual(resOk, {shared: true, cancelled: false});

  assert.equal(isUserCancelledError(new Error("Session changed; export cancelled")), false);
  const abortErr = new Error("Aborted");
  abortErr.name = "AbortError";
  assert.equal(isUserCancelledError(abortErr), true);
  const notAllowedErr = new Error("Denied");
  notAllowedErr.name = "NotAllowedError";
  assert.equal(isUserCancelledError(notAllowedErr), true);
});
