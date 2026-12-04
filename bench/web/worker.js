// Runs the Go prover in a Web Worker and reports timings to the page.
importScripts("wasm_exec.js");
const now = () => performance.now();
const fetchBytes = async (url) => new Uint8Array(await (await fetch(url)).arrayBuffer());
(async () => {
  const out = { userAgent: navigator.userAgent, cores: navigator.hardwareConcurrency, crossOriginIsolated: self.crossOriginIsolated };
  try {
    let t = now();
    const go = new Go();
    const ready = new Promise((r) => (self.zkReady = r));
    const { instance } = await WebAssembly.instantiateStreaming(fetch("zk.wasm"), go.importObject);
    go.run(instance);
    await ready;
    out.wasmStartMs = now() - t;
    const mem = () => Math.round(instance.exports.mem.buffer.byteLength / (1 << 20));

    t = now();
    const [ccs, pk, vk] = await Promise.all([fetchBytes("keys/ccs.bin"), fetchBytes("keys/pk.bin"), fetchBytes("keys/vk.bin")]);
    out.fetchKeysMs = now() - t;
    out.keyBytes = { ccs: ccs.length, pk: pk.length, vk: vk.length };

    t = now();
    out.load = JSON.parse(self.zkLoad(ccs, pk, vk));
    out.loadMs = now() - t;
    out.memAfterLoadMB = mem();
    if (out.load.error) throw new Error(out.load.error);

    out.proofs = [];
    const rounds = +(new URL(self.location).searchParams.get("rounds") || 3);
    for (let i = 0; i < rounds; i++) {
      const r = JSON.parse(self.zkProve());
      if (r.error) throw new Error(r.error);
      r.memMB = mem();
      out.proofs.push(r);
      postMessage({ progress: `proof ${i + 1}/${rounds}: ${Math.round(r.proveMs)} ms` });
    }
    out.peakMemMB = mem(); // wasm memory never shrinks, so its size is the peak
  } catch (e) {
    out.error = String(e && e.stack || e);
  }
  postMessage({ done: out });
})();
