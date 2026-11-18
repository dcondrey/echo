import init, { verifyR8 } from "./echo_wave62_verifier.js";

const ready = init();

self.onmessage = async ({ data }) => {
  try {
    await ready;
    const result = verifyR8(data.publicInput, data.proof, data.deviceKey);
    self.postMessage({ result: JSON.parse(result) });
  } catch (error) {
    self.postMessage({ error: String(error) });
  }
};
