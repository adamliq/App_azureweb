// Formatters. Pure functions (tested in test/ui.test.mjs); every one returns "–" for a value
// that is not usable, since an imported report can hold anything.
export const DASH = "\u2013";
const bad = (n) => n === null || n === undefined || (typeof n === "number" && Number.isNaN(n));

export const fmtNum = (n, d = 0) => (bad(n) ? DASH : Number(n).toLocaleString("en-US", { maximumFractionDigits: d, minimumFractionDigits: d }));
export const fmtScore = (s) => (bad(s) || !Number.isFinite(Number(s)) ? DASH : Number(s).toFixed(3));
export const fmtPct = (x, d = 0) => (bad(x) ? DASH : `${(100 * x).toFixed(d)}%`);

const validDate = (ms) => { const d = typeof ms === "number" && Number.isFinite(ms) && ms ? new Date(ms) : null; return d && Number.isFinite(d.getTime()) ? d : null; };
/** UTC "YYYY-MM-DD HH:MM:SSZ" from epoch seconds. */
export const fmtTime = (t) => { const d = validDate(t * 1000); return d ? d.toISOString().replace("T", " ").slice(0, 19) + "Z" : DASH; };
export const fmtDay = (t) => { const d = validDate(t * 1000); return d ? d.toISOString().slice(0, 10) : DASH; };
export const fmtWhen = (ms) => { const d = validDate(ms); return d ? d.toISOString().replace("T", " ").slice(0, 16) + "Z" : DASH; };
export function fmtBytes(b) {
  if (bad(b)) return DASH;
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  b = Number(b);
  while (Math.abs(b) >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(Math.abs(b) >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}
/** 45s, 12m, 3.5h, 2.0d */
export function fmtDur(s) {
  if (bad(s)) return DASH;
  s = Math.abs(Number(s));
  return s < 120 ? `${Math.round(s)}s` : s < 7200 ? `${Math.round(s / 60)}m` : s < 172800 ? `${(s / 3600).toFixed(1)}h` : `${(s / 86400).toFixed(1)}d`;
}
/** +offset from the start of a chain: "+0s", "+6m", "+1.2h" */
/** "1 session", "3 sessions", "1 entity", "2 entities". */
export const plural = (n, one, many = `${one}s`) => `${fmtNum(n)} ${Number(n) === 1 ? one : many}`;
export const fmtOffset = (s) => (bad(s) ? DASH : `+${fmtDur(s)}`);
export const fmtMs = (ms) => (bad(ms) ? DASH : ms < 10 ? `${Number(ms).toFixed(2)} ms` : ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(2)} s`);
/** "WebGPU", "WASM ×7", "JS ×7", "single", "page" */
export function rungLabel(rung, P) {
  if (!rung) return DASH;
  const name = { gpu: "WebGPU", wasm: "WASM", js: "JS", single: "single worker", main: "page thread" }[rung] || rung;
  return (rung === "wasm" || rung === "js") && P ? `${name} \u00d7${P}` : name;
}
export const storageLabel = (k) => ({ "opfs-sync": "OPFS (sync)", opfs: "OPFS", idb: "IndexedDB", memory: "memory only" }[k] || k || DASH);

/**
 * The change from prev to cur: {dir: "up" | "down" | "flat", text: "+12 (+5%)"}; dir null and a
 * dash when either side is unusable. The arrow and the sign carry the direction (never colour alone).
 */
export function fmtDelta(cur, prev) {
  if (bad(cur) || bad(prev)) return { dir: null, text: DASH, arrow: "" };
  const d = Number(cur) - Number(prev);
  const dir = d > 0 ? "up" : d < 0 ? "down" : "flat";
  const pct = Number(prev) ? ` (${d > 0 ? "+" : d < 0 ? "\u2212" : "\u00b1"}${Math.abs((100 * d) / Number(prev)).toFixed(0)}%)` : "";
  const n = Math.abs(d).toLocaleString("en-US", { maximumFractionDigits: 1 });
  return { dir, text: `${d > 0 ? "+" : d < 0 ? "\u2212" : "\u00b1"}${n}${pct}`, arrow: dir === "up" ? "\u25b2" : dir === "down" ? "\u25bc" : "\u25c6" };
}

const GiB = 2 ** 30;
/** bytes as GB with d decimals ("?" when not a number) */
export const fmtGB = (b, d = 1) => (Number.isFinite(Number(b)) ? `${(Number(b) / GiB).toFixed(d)} GB` : "?");
/** The estimate and the budget, with as many decimals (up to 3) as it takes to tell them apart:
 *  never "about 0.2 GB, more than the 0.2 GB". */
export const gbPair = (a, b) => {
  let d = 1;
  while (d < 3 && fmtGB(a, d) === fmtGB(b, d) && Number(a) !== Number(b)) d++;
  return [fmtGB(a, d), fmtGB(b, d)];
};
