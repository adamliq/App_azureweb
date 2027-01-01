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
