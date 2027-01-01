// Page preferences of 0.1.7 that live in localStorage (design 0.1.7 section 14): option words
// and switches only, never an address, a worker ID, a token or a query.

const MARKS_KEY = "webprint:marksSources";

/** The Settings switch for the marks-only sources (AKS audit, DNS; R41): off by default */
export function marksSourcesOn() {
  try { return localStorage.getItem(MARKS_KEY) === "1"; } catch { return false; }
}
export function setMarksSourcesOn(on) {
  try { if (on) localStorage.setItem(MARKS_KEY, "1"); else localStorage.removeItem(MARKS_KEY); } catch { /* storage blocked */ }
  return !!on;
}

// 0.1.8 (design 8.4): the baseline sample minimum, a number of percent only
const SAMPLE_MIN_KEY = "webprint:sampleMinPct";
export const SAMPLE_MIN_DEFAULT = 2;
export const SAMPLE_MIN_RANGE = [1, 100];

/** a valid minimum (1..100, at most one decimal) or null */
export function checkSampleMin(v) {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < SAMPLE_MIN_RANGE[0] || n > SAMPLE_MIN_RANGE[1]) return null;
  return Math.round(n * 10) / 10;
}

/** The minimum fraction in percent for every planIr and buildBaseline of a baseline (default 2) */
let sessionMin = null;
export function sampleMinPct() {
  if (sessionMin !== null) return sessionMin;
  try { return checkSampleMin(localStorage.getItem(SAMPLE_MIN_KEY)) ?? SAMPLE_MIN_DEFAULT; } catch { return SAMPLE_MIN_DEFAULT; }
}
/** The refusal card's "Lower the minimum" (this page load only; Settings keeps its value) */
export function setSessionSampleMin(v) { sessionMin = checkSampleMin(v); return sampleMinPct(); }
/** Store a minimum (the default is not stored); → the value in force */
export function setSampleMinPct(v) {
  const n = checkSampleMin(v);
  sessionMin = null;
  try { if (n === null || n === SAMPLE_MIN_DEFAULT) localStorage.removeItem(SAMPLE_MIN_KEY); else localStorage.setItem(SAMPLE_MIN_KEY, String(n)); } catch { /* storage blocked */ }
  return n ?? SAMPLE_MIN_DEFAULT;
}
