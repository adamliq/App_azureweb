// The searches the page runs (splunk/DESIGN.md sections 6.3 and 6.4): macro calls only, so a
// customer repoints the app by editing `webprint_index` / `webprint_sourcetype`, never the
// code. Results come back as CSV; the census and skew parsers live here.

import { SCHEMA } from "../engine/ir.js";
import { NetClassifier } from "../engine/net.js";

export const MACROS = Object.freeze({ web: "webprint_ir_web", extras: "webprint_ir_extras",
  census: "webprint_census", extrasCensus: "webprint_extras_census", skew: "webprint_skew" });
/** The `_nocisa` variants (app setting cisa = off, design 11.4): the same IR without the CISA
 * block; f29 stays empty and the `~end` row's f29 says "off". */
export const NOCISA = "_nocisa";
const variant = (name, cisa) => (cisa === false ? name + NOCISA : name);
/** The `_marks` variants of the extras IR and census (the app's Settings switch for the
 * marks-only sources AKS audit and DNS, design 0.1.7 R41; off by default). */
export const MARKS = "_marks";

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

/**
 * The IR search of one slice kind ("web" | "extras"). With `target` (normalised CIDRs from
 * engine/target.js), the web search is the targeted one (splunk/DESIGN.md 22.3); the extras
 * search is never filtered.
 */
export function irSearch(kind, defs = null, { target = null, cisa = true, marks = false, window = null } = {}) {
  const m = kind === "extras" && marks === true ? MACROS.extras + MARKS : MACROS[kind];
  if (!m || (kind !== "web" && kind !== "extras")) throw new Error(`unknown IR kind ${kind}`);
  // the SPL window clause (0.1.8 design 4.5, D3): web slices only, from two validated integers
  const w = kind === "web" && window ? windowArgs(window) : null;
  if (kind === "web" && target && target.length) return expandMacros(targetWebSearch(target, { cisa, window: w }), defs);
  if (w) return expandMacros(windowWebSearch(w[0], w[1], { cisa }), defs);
  return expandMacros("`" + variant(m, cisa) + "`", defs);
}

// ------------------------------------------------------------------ the SPL window clause
// ir.window_args / window_where / window_web_search, byte-equal (vectors.json "window_spl"). A
// web row is kept unless its f00 is an exact UTC ISO time (Z or naive, the forms the engine
// reads exactly) whose whole second lies outside [a, b): a superset of what the parser keeps
// (its time is in [S, S + 1) for whole second S; for whole a, b: a <= t < b iff a <= S < b).
// Other categories and rows without such a time are kept; the parser's window still decides.
// Inline text from two integers the code computes (no macro with arguments: macros.conf is
// unchanged), so no user text reaches SPL.
export const WINDOW_CATS = Object.freeze(["afd", "waf", "apim", "app", "agw", "agwf"]);
const WINDOW_TIME_RE = "^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]+)?Z?$";

/** [floor(a), ceil(b)] as whole epoch seconds, or null (no clause; never text) */
export function windowArgs(window) {
  if (!Array.isArray(window) || window.length !== 2) return null;
  if (!window.every((x) => typeof x === "number")) return null;
  const a = Math.floor(window[0]), b = Math.ceil(window[1]);
  if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || !(b > a)) return null;
  return [a, b];
}

export function windowWhere(a, b) {
  const w = windowArgs([a, b]);
  if (!w) throw new Error("windowWhere: the window must be two numbers a < b");
  return `eval wp_w=if(match(f00, "${WINDOW_TIME_RE}"), strptime(substr(f00, 1, 10) . " " . substr(f00, 12, 8) . " +0000", "%Y-%m-%d %H:%M:%S %z"), null()) ` +
    `| where isnull(wp_w) OR (wp_w>=${w[0]} AND wp_w<${w[1]}) OR NOT in(cat, ${WINDOW_CATS.map((c) => `"${c}"`).join(", ")})`;
}

export function windowWebSearch(a, b, { cisa = true } = {}) {
  return "`webprint_base` `webprint_web_terms` | `" + variant("webprint_ir_web_body", cisa) + "` | " + windowWhere(a, b) + " `" + variant("webprint_ir_tail", cisa) + "`";
}

/**
 * Extra-source events per hour (tstats): rows t, count. A targeted plan fetches every one of
 * them (they are never filtered by IP), so its estimate counts them.
 */
export function extrasCensusSearch(defs = null, { marks = false } = {}) {
  return expandMacros("| `" + MACROS.extrasCensus + (marks === true ? MARKS : "") + "` | eval t=_time | fields t count", defs);
}

/**
 * The k probe (splunk/PERFORMANCE.md "Memory guard"): the census counts Event Hub *events*, the
 * IR search expands each into its *records* (`webprint_records` mvexpands the records array), so
 * one census event can be many IR rows. The probe reads the newest `n` events of the window and
 * counts both: rows events, records. `n` is a whole number the code chooses, never user text.
 */
export const KPROBE_EVENTS = 2000;
export function kProbeSearch(defs = null, { n = KPROBE_EVENTS, terms = null } = {}) {
  const k = Math.max(1, Math.min(100_000, Math.floor(Number(n) || KPROBE_EVENTS)));
  // terms "extras" / "extras_marks" (0.1.8 R2): the same probe over the extra sources only (kx)
  const t = terms === "extras" ? " `webprint_extra_terms`" : terms === "extras_marks" ? " `webprint_extra_terms_marks`" : "";
  return expandMacros("`webprint_base`" + t + " | head " + k + " | streamstats count as wp_ev | `webprint_records` | stats count as records dc(wp_ev) as events", defs);
}

/** The 900 s census of a sampled plan's sub-hour tiles (0.1.8 R8): inline, no user text */
export function fineCensusSearch(defs = null) {
  return expandMacros("| tstats count where `webprint_base` by _time span=15m | eval t=_time - (_time % 900) | fields t count", defs);
}

/** 900 s census CSV → sorted [[binStart, events]] */
export function parseFineCensus(text) {
  const m = new Map();
  for (const o of csvObjects(text)) {
    const t = epochOf(o.t ?? o._time);
    const c = Number(o.count);
    if (Number.isFinite(t) && Number.isFinite(c) && c > 0) { const b = Math.floor(t / 900) * 900; m.set(b, (m.get(b) || 0) + c); }
  }
  return [...m.entries()].sort((a, b) => a[0] - b[0]);
}

/** {events, records, k}: k = records per event (2 decimals, so k = 1 plans keep their ids); 1 without a sample */
export function parseKProbe(text) {
  const o = csvObjects(text)[0] || {};
  const events = Number(o.events), records = Number(o.records);
  if (!(Number.isFinite(events) && events > 0) || !(Number.isFinite(records) && records >= 0)) return { events: 0, records: 0, k: 1 };
  return { events, records, k: kOf(records, events) };
}

/** records / events rounded to 2 decimals, at least 0.01 */
export function kOf(records, events) {
  if (!(events > 0) || !(records >= 0)) return 1;
  return Math.max(0.01, Math.round((records / events) * 100) / 100);
}

/** Events per hour (tstats): rows t (epoch), count. With `target`, only the target's events. */
export function censusSearch(defs = null, { target = null } = {}) {
  if (target && target.length) return expandMacros(targetCensusSearch(target), defs);
  return expandMacros("| `" + MACROS.census + "` | eval t=_time | fields t count", defs);
}

// --------------------------------------------------------------------- targeted searches
// ir.target_terms / target_where / target_web_search / target_census_search (22.3), byte-equal
// to Python (vectors.json "target.spl"). Built from normalised CIDRs only; any other text throws.

export const TARGET_CIDR_RE = /^(?:[0-9.]+\/\d{1,2}|[0-9a-f:]+\/\d{1,3})$/;

function checkCidrs(cidrs) {
  if (!Array.isArray(cidrs) || !cidrs.length) throw new Error("targeted search: no CIDRs");
  for (const c of cidrs) {
    if (typeof c !== "string" || !TARGET_CIDR_RE.test(c)) throw new Error(`targeted search: not a normalised CIDR: ${JSON.stringify(c)}`);
  }
  return cidrs;
}

/**
 * The raw-term of one CIDR, or null. IPv6 has none, even for one address: logs may spell it
 * expanded, with leading zeros or in upper case, which one TERM cannot cover (the exact filter
 * and the engine accept every spelling).
 */
function termOf(c) {
  const [a, p] = c.split("/");
  const n = Number(p);
  if (a.includes(":")) return null;
  const o = a.split(".");
  if (n === 32) return `${a}*`;
  if (n >= 24) return `${o[0]}.${o[1]}.${o[2]}.*`;
  if (n >= 16) return `${o[0]}.${o[1]}.*`;
  return null;
}

/** "(TERM(t1) OR TERM(t2) ...)", terms de-duplicated in CIDR order; "" when any CIDR has none */
export function targetTerms(cidrs) {
  checkCidrs(cidrs);
  const terms = [];
  for (const c of cidrs) {
    const t = termOf(c);
    if (t === null) return "";
    if (!terms.includes(t)) terms.push(t);
  }
  return "(" + terms.map((t) => `TERM(${t})`).join(" OR ") + ")";
}

/** where isnotnull(mvfilter(cidrmatch("c1", wp_ips) OR ...)) */
export function targetWhere(cidrs) {
  checkCidrs(cidrs);
  return "where isnotnull(mvfilter(" + cidrs.map((c) => `cidrmatch("${c}", wp_ips)`).join(" OR ") + "))";
}

/** The targeted web IR search: raw-term prefilter, the projection, wp_ips, the exact filter */
export function targetWebSearch(cidrs, { cisa = true, window = null } = {}) {
  const terms = targetTerms(cidrs);
  return ["`webprint_base` `webprint_web_terms`", terms, "| `" + variant("webprint_ir_web_body", cisa) + "` | `webprint_target_ips` |",
    targetWhere(cidrs), window ? "| " + windowWhere(window[0], window[1]) : "", "`" + variant("webprint_ir_tail", cisa) + "`"].filter((x) => x !== "").join(" ");
}

/** The targeted census (today's census when the prefilter is empty) */
export function targetCensusSearch(cidrs) {
  const terms = targetTerms(cidrs);
  if (!terms) return "| `" + MACROS.census + "` | eval t=_time | fields t count";
  return "| tstats count where `webprint_base` " + terms + " by _time span=1h | eval t=_time | fields t count";
}

// ir.TARGET_IP_FIELDS / ir.TARGET_XFF: the slots webprint_target_ips reads
export const TARGET_IP_FIELDS = Object.freeze({ afd: Object.freeze(["clientip", "socketip"]),
  waf: Object.freeze(["clientip", "socketip"]), apim: Object.freeze(["calleripaddress"]), app: Object.freeze(["cip"]) });
export const TARGET_XFF = Object.freeze(["apim", "requestheaders"]);

const XFF_RE = /\[[ \t\n\v\f\r]*"x-forwarded-for"[ \t\n\v\f\r]*,[ \t\n\v\f\r]*"([^"]*)"/gi;
const BRACKET_RE = /^\[([^\]]*)\][^]*$/;
const SLOT_OF = new Map();
for (const [cat, d] of Object.entries(SCHEMA.web)) SLOT_OF.set(cat, new Map(d.fields.map((f, i) => [f, i + 1])));

/** The candidate client addresses of a projected web row, as webprint_target_ips computes wp_ips
 * (ir._row_ips); null for rows that are not web rows */
export function targetRowIps(row) {
  const cat = row && row[0];
  const fields = Object.hasOwn(TARGET_IP_FIELDS, cat) ? TARGET_IP_FIELDS[cat] : null;
  if (!fields) return null;
  const slots = SLOT_OF.get(cat);
  const vals = [];
  for (const f of fields) {
    const i = slots.get(f);
    if (i < row.length && row[i]) vals.push(row[i]);
  }
  if (cat === TARGET_XFF[0]) {
    const i = slots.get(TARGET_XFF[1]);
    const h = i < row.length ? row[i] || "" : "";
    const hops = h ? [...h.matchAll(XFF_RE)].map((m) => m[1]) : [];
    if (hops.length) vals.push(...hops.join(",").split(","));
  }
  return vals.map((v) => {
    v = v.replace(/^[ \t]+|[ \t]+$/g, "");
    if (v.startsWith("[")) { const m = BRACKET_RE.exec(v); return m ? m[1] : v; }
    if (v.split(":").length === 2) return v.split(":", 1)[0];
    return v;
  });
}

const ROW_NC = new Map();

/**
 * ir.target_row_keep: the reference of the SPL superset filter on one IR row. A web row is kept
 * when a candidate client address is in a CIDR; extra-source, ~drop and ~end rows always are.
 */
export function targetRowKeep(row, cidrs) {
  const ips = targetRowIps(row);
  if (ips === null) return true;
  const key = checkCidrs(cidrs).join("\u0000");
  let nc = ROW_NC.get(key);
  if (!nc) {
    if (ROW_NC.size > 16) ROW_NC.clear();
    ROW_NC.set(key, nc = new NetClassifier(cidrs));
  }
  return ips.some((v) => v && nc.contains(v));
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
