// The Edge enhanced-security-mode banner (DESIGN.md 10.6), shown by the UI's CapabilityBanner.
export const ESM_TEXT = "Microsoft Edge's enhanced security mode is running this page without its JavaScript compiler, " +
  "so analysis will be several times slower. Ask your administrator to add this Splunk site to the " +
  "JavaScriptJitAllowedForSites policy (or turn enhanced security off for this site from the padlock icon).";

/** The banner text when the JIT probe failed on Edge, else null. */
export function esmBanner(caps) {
  if (!caps || caps.jit?.ok !== false) return null;
  return caps.ua?.brand === "Edge" ? ESM_TEXT : null;
}

/** Other capability notes for the banner: insecure page, no GPU adapter, memory-only storage. */
export function capabilityNotes(caps, storage) {
  const out = [];
  const esm = esmBanner(caps);
  if (esm) out.push({ id: "esm", level: "warn", text: esm });
  if (caps && !caps.secure) out.push({ id: "insecure", level: "warn", text: "This page is not served over HTTPS, so WebGPU and OPFS are unavailable; webprint runs on its slower rungs. Use HTTPS for Splunk Web." });
  if (storage === "memory") out.push({ id: "memory", level: "warn", text: "Browser storage is unavailable here (private window or policy): nothing is saved when this tab closes." });
  return out;
}
