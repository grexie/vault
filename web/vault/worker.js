importScripts("/wasm_exec.js");
const go = new Go();
async function loadWorkerWasm() {
  let result;
  if (typeof WebAssembly.instantiateStreaming === "function") {
    try {
      result = await WebAssembly.instantiateStreaming(fetch("/vault-worker.wasm", {cache: "no-cache"}), go.importObject);
    } catch {
      const resp = await fetch("/vault-worker.wasm", {cache: "no-cache"});
      if (!resp.ok) throw new Error(`Failed to load Vault worker (${resp.status})`);
      result = await WebAssembly.instantiate(await resp.arrayBuffer(), go.importObject);
    }
  } else {
    const resp = await fetch("/vault-worker.wasm", {cache: "no-cache"});
    if (!resp.ok) throw new Error(`Failed to load Vault worker (${resp.status})`);
    result = await WebAssembly.instantiate(await resp.arrayBuffer(), go.importObject);
  }
  go.run(result.instance);
  const deadline = Date.now() + 10000;
  while (typeof self.vaultOperation !== "function") {
    if (Date.now() > deadline) throw new Error("Vault worker timed out while starting");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}
const ready = loadWorkerWasm();
let readyPromise = ready;
function ensureReady() {
  if (!readyPromise) readyPromise = loadWorkerWasm();
  return readyPromise.catch((err) => {
    readyPromise = null;
    throw err;
  });
}
onmessage = async ({data}) => {
  try {
    await ensureReady();
    const response = JSON.parse(self.vaultOperation(JSON.stringify(data.input)));
    postMessage({id: data.id, ...response});
  } catch (error) {
    postMessage({id: data.id, error: error.message || "Browser operation failed"});
  }
};
