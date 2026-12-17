// The searches the page runs (splunk/DESIGN.md sections 6.3 and 6.4): macro calls only, so a
// customer repoints the app by editing `webprint_index` / `webprint_sourcetype`, never the
// code. Results come back as CSV; the census and skew parsers live here.

export const MACROS = Object.freeze({ web: "webprint_ir_web", extras: "webprint_ir_extras",
  census: "webprint_census", skew: "webprint_skew" });

/** Expand `name` references (no arguments) with given definitions (tests, the docker harness). */
export function expandMacros(search, defs, depth = 8) {
  if (!defs) return search;
  for (let k = 0; k < depth; k++) {
    let changed = false;
    for (const [name, d] of Object.entries(defs)) {
      const tok = "`" + name + "`";
      if (search.includes(tok)) { search = search.split(tok).join(d); changed = true; }
    }
    if (!changed) break;
  }
  return search;
}

/** The IR search of one slice kind ("web" | "extras"). */
export function irSearch(kind, defs = null) {
  const m = MACROS[kind];
  if (!m || (kind !== "web" && kind !== "extras")) throw new Error(`unknown IR kind ${kind}`);
  return expandMacros("`" + m + "`", defs);
}

/** Events per hour (tstats): rows t (epoch), count. */
export function censusSearch(defs = null) {
  return expandMacros("| `" + MACROS.census + "` | eval t=_time | fields t count", defs);
}

export function skewSearch(defs = null) {
  return expandMacros("`" + MACROS.skew + "`", defs);
}

/** Generic CSV text → array of {column: value} objects (small results only). */
export function csvObjects(text) {
  const rows = [];
  let head = null;
  for (const r of splitCsv(text)) {
    if (!head) { head = r; continue; }
    if (r.length === 1 && r[0] === "") continue;
    const o = {};
    head.forEach((h, k) => { o[h] = r[k] ?? ""; });
    rows.push(o);
  }
  return rows;
}

export function splitCsv(text) {
  const out = [];
  let row = [], f = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; }
      else f += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(f); f = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(f); out.push(row); row = []; f = "";
    } else f += c;
  }
  if (f !== "" || row.length) { row.push(f); out.push(row); }
  return out;
}

function epochOf(v) {
  const n = Number(v);
  if (v !== "" && Number.isFinite(n)) return n;
  // "2026-12-04 00:00:00.000 GMT" / ISO forms, when _time came back formatted
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*(Z|GMT|UTC|[+-]\d{2}:?\d{2})?$/.exec(String(v).trim());
  if (!m) return NaN;
  let t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
  const z = m[8];
  if (z && /^[+-]/.test(z)) {
    const s = z.replace(":", "");
    t -= (s[0] === "-" ? -1 : 1) * (Number(s.slice(1, 3)) * 3600 + Number(s.slice(3, 5)) * 60);
  }
  return t;
}

/** Census CSV → sorted [[hourStart, events]] (zero hours omitted). */
export function parseCensus(text) {
  const out = [];
  for (const o of csvObjects(text)) {
    const t = epochOf(o.t ?? o._time);
    const c = Number(o.count);
    if (Number.isFinite(t) && Number.isFinite(c) && c > 0) out.push([Math.floor(t / 3600) * 3600, c]);
  }
  out.sort((a, b) => a[0] - b[0]);
  // merge duplicates (several indexers may report one hour)
  const m = [];
  for (const [t, c] of out) {
    if (m.length && m[m.length - 1][0] === t) m[m.length - 1][1] += c;
    else m.push([t, c]);
  }
  return m;
}

/** Skew CSV → {count, p01, p99, max, min} (numbers or null). */
export function parseSkew(text) {
  const o = csvObjects(text)[0] || {};
  const num = (x) => (x === undefined || x === "" || !Number.isFinite(Number(x)) ? null : Number(x));
  return { count: num(o.count) ?? 0, p01: num(o.p01), p99: num(o.p99), max: num(o.max), min: num(o.min) };
}

export const PAD_MIN = 300, PAD_MAX = 3600, PAD_DEFAULT = 3600;

/**
 * The pad the skew sample suggests: how far an event's _time may lie from its records' times.
 * SplunkSource does not use it as the pad (it uses PAD_DEFAULT unless the user overrides),
 * because a 5 000-event sample understates the spread; it is shown and drives a warning.
 * The extremes (min/max) are used, not the percentiles of section 6.4: one Event Hub body can
 * hold records spread over most of an hour (the docker run measured 3 542 s), and a pad below
 * the spread silently drops rows at slice edges. Clamped to [300, 3600]; no sample → 3600.
 */
export function padFromSkew(s) {
  if (!s || !s.count) return PAD_DEFAULT;
  const vals = [s.p01, s.p99, s.max, s.min].filter((x) => x !== null && Number.isFinite(x)).map(Math.abs);
  if (!vals.length) return PAD_DEFAULT;
  return Math.min(PAD_MAX, Math.max(PAD_MIN, Math.ceil(Math.max(...vals)) + 60));
}
