// Capability detection (DESIGN.md 10.2), run once in the engine worker at init (~100 ms).
// Every probe is wrapped: a missing feature is a normal outcome, never an error.

import { compileKernels } from "../wasm/loader.js";
import { gpuInfo } from "../gpu/device.js";
import { now } from "./sched.js";

const MIN_MODULE = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);

const safe = async (f, d = null) => { try { return await f(); } catch { return d; } };

/** JIT probe (10.6): 16 passes of a multiply-add loop over 64K floats, after one warm-up. With a
 * JIT this takes 1-3 ms; interpreted (Edge enhanced security mode, --jitless) 20-60 ms. */
export function jitProbe() {
  const a = new Float32Array(65536);
  for (let i = 0; i < a.length; i++) a[i] = (i % 97) / 97;
  const pass = () => { let s = 0; for (let i = 0; i < a.length; i++) s = s * 0.999 + a[i] * 1.0001; return s; };
  pass();
  const t0 = now();
  let x = 0;
  for (let r = 0; r < 16; r++) x += pass();
  const ms = now() - t0;
  return { ms: Math.round(ms * 100) / 100, ok: ms < 12, sink: x > 0 };
}

export function uaInfo() {
  const nav = typeof navigator !== "undefined" ? navigator : {};
  const brands = nav.userAgentData?.brands || [];
  const ua = nav.userAgent || "";
  const edge = brands.find((b) => /Edge/i.test(b.brand)) || (/Edg\/(\d+)/.exec(ua) && { brand: "Edge", version: /Edg\/(\d+)/.exec(ua)[1] });
  const chrome = brands.find((b) => /Chrom/i.test(b.brand)) || (/Chrome\/(\d+)/.exec(ua) && { brand: "Chrome", version: /Chrome\/(\d+)/.exec(ua)[1] });
  const b = edge || chrome;
  return { brand: edge ? "Edge" : chrome ? "Chrome" : "other", major: b ? Number(b.version) : 0 };
}

export async function detectCaps({ withGpu = true } = {}) {
  const g = globalThis;
  const nav = typeof navigator !== "undefined" ? navigator : {};
  const caps = {
    secure: !!g.isSecureContext, coi: !!g.crossOriginIsolated,
    cores: nav.hardwareConcurrency || 1, memGB: nav.deviceMemory ?? 8,
    workers: typeof g.Worker !== "undefined", nestedWorkers: typeof g.WorkerGlobalScope !== "undefined" && typeof g.Worker !== "undefined",
    wasm: typeof g.WebAssembly !== "undefined", wasmCompileAllowed: false, wasmSimd: false, wasmRelaxed: null,
    gpu: null, gpuReason: null,
    opfs: !!nav.storage?.getDirectory, opfsSync: typeof g.FileSystemSyncAccessHandle !== "undefined", idb: typeof g.indexedDB !== "undefined",
    buckets: !!nav.storageBuckets, persisted: null, quota: null, usage: null,
    gunzip: typeof g.DecompressionStream !== "undefined", brotli: false, f16: typeof g.Float16Array !== "undefined",
    yield: typeof g.scheduler?.yield === "function", postTask: typeof g.scheduler?.postTask === "function",
    loaf: !!g.PerformanceObserver?.supportedEntryTypes?.includes?.("long-animation-frame"),
    webLocks: !!nav.locks?.request, webgl2: false, offscreen: typeof g.OffscreenCanvas !== "undefined",
    jit: jitProbe(), ua: uaInfo(), wasmError: null,
  };
  if (caps.wasm) {
    try { await WebAssembly.compile(MIN_MODULE); caps.wasmCompileAllowed = true; } catch (e) { caps.wasmError = `${e.name}: ${e.message}`; }
    if (caps.wasmCompileAllowed) {
      try { await compileKernels(); caps.wasmSimd = true; } catch (e) { caps.wasmError = `${e.name}: ${e.message}`; }
    }
  }
  caps.brotli = await safe(() => { new DecompressionStream("brotli"); return true; }, false);
  if (caps.offscreen) caps.webgl2 = await safe(() => !!new OffscreenCanvas(1, 1).getContext("webgl2"), false);
  caps.persisted = await safe(() => nav.storage?.persisted?.() ?? null, null);
  const est = await safe(() => nav.storage?.estimate?.(), null);
  if (est) { caps.quota = est.quota ?? null; caps.usage = est.usage ?? null; }
  if (withGpu) {
    const gi = await safe(() => gpuInfo(), { ok: false, reason: "WebGPU probe failed" });
    if (gi.ok) caps.gpu = gi.info; else caps.gpuReason = gi.reason;
  }
  return caps;
}

/** A short digest of what changes the benchmark decision (10.3): browser major, adapter. */
export function capsDigest(caps, build = "") {
  return [build, caps.ua.brand, caps.ua.major, caps.cores, caps.wasmSimd ? "simd" : "nosimd",
    caps.gpu ? `${caps.gpu.vendor}/${caps.gpu.architecture}/${caps.gpu.device}/${caps.gpu.isFallback ? "fb" : "hw"}` : "nogpu"].join("|");
}

/** Pool size (8.1): clamp(cores - 1, 1, 8), lowered to fit deviceMemory. */
export function poolSize(caps, perWorkerGB = 0.5) {
  const p = Math.max(1, Math.min(8, (caps.cores || 1) - 1));
  return Math.max(1, Math.min(p, Math.floor((caps.memGB || 8) * 0.5 / perWorkerGB)));
}
