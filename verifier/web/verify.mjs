const MAX_EXPORT_BYTES = 1 << 28;
const MAX_PROOF_BYTES = 2 << 20;

export function verifyR8(publicInput, proof, deviceKey, { timeoutMs = 60000 } = {}) {
  if (!(publicInput instanceof Uint8Array) || publicInput.length > MAX_EXPORT_BYTES ||
      !(proof instanceof Uint8Array) || proof.length > MAX_PROOF_BYTES ||
      !(deviceKey instanceof Uint8Array) || deviceKey.length !== 32) {
    return Promise.reject(new Error("invalid verification input type or length"));
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000) {
    return Promise.reject(new Error("timeoutMs must be an integer in 1..120000"));
  }
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./verify-worker.mjs", import.meta.url), { type: "module" });
    const finish = (callback, value) => {
      clearTimeout(timer);
      worker.terminate();
      callback(value);
    };
    const timer = setTimeout(() => finish(reject, new Error("verification timed out")), timeoutMs);
    worker.onmessage = ({ data }) => data.error
      ? finish(reject, new Error(data.error))
      : finish(resolve, data.result);
    worker.onerror = (event) => finish(reject, new Error(event.message || "verification worker failed"));
    try {
      worker.postMessage({ publicInput, proof, deviceKey });
    } catch (error) {
      finish(reject, error);
    }
  });
}
