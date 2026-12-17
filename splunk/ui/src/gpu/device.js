// WebGPU adapter and device (DESIGN.md 10.2): no adapter (VDI, blocklisted GPU, Edge Lockdown,
// plain HTTP) is a normal outcome. A lost device drops the session to the next rung.

export class GpuLost extends Error {
  constructor(m = "the GPU device was lost") { super(m); this.name = "GpuLost"; }
}

let current = null;

export async function gpuInfo() {
  const g = typeof navigator !== "undefined" ? navigator.gpu : null;
  if (!g) return { ok: false, reason: "navigator.gpu is absent (not a secure context, or WebGPU is off)" };
  let adapter = null;
  try { adapter = await g.requestAdapter({ powerPreference: "high-performance" }); } catch (e) { return { ok: false, reason: `requestAdapter failed: ${e.message}` }; }
  if (!adapter) return { ok: false, reason: "no WebGPU adapter (VDI, blocklisted GPU or policy)" };
  const info = adapter.info || {};
  const L = adapter.limits;
  return { ok: true, adapter,
    info: { vendor: info.vendor || "", architecture: info.architecture || "", device: info.device || "", description: info.description || "",
      features: [...adapter.features].sort(), maxBinding: L.maxStorageBufferBindingSize, maxBuffer: L.maxBufferSize,
      maxWorkgroupStorage: L.maxComputeWorkgroupStorageSize, isFallback: !!(info.isFallbackAdapter ?? adapter.isFallbackAdapter) } };
}

/** The shared device; `onLost(reason)` is called once if it is lost. */
export async function getDevice({ onLost = null } = {}) {
  if (current && !current.lost) return current;
  const gi = await gpuInfo();
  if (!gi.ok) throw new Error(gi.reason);
  const want = ["shader-f16", "subgroups", "timestamp-query"].filter((f) => gi.adapter.features.has(f));
  const L = gi.adapter.limits;
  const device = await gi.adapter.requestDevice({ requiredFeatures: want,
    requiredLimits: { maxStorageBufferBindingSize: L.maxStorageBufferBindingSize, maxBufferSize: L.maxBufferSize,
      maxStorageBuffersPerShaderStage: Math.min(8, L.maxStorageBuffersPerShaderStage) } });
  const d = { device, info: gi.info, lost: null, listeners: new Set(onLost ? [onLost] : []) };
  device.lost.then((x) => {
    d.lost = x?.message || x?.reason || "lost";
    for (const f of d.listeners) { try { f(d.lost); } catch { /* listener */ } }
  });
  current = d;
  return d;
}

/** Test hook: lose the device as a driver reset would. */
export function loseDevice() { current?.device.destroy(); }
export const deviceState = () => current;
