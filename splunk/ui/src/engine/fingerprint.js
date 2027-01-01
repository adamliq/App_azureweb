// fingerprint.py: SessionAgg -> Fingerprint: the Key Signals of one session in three pillars
// (novelty, pace, structure), its features, its text and its weighted token bag (DESIGN.md
// sections 10 and 11). `fingerprintAgg` is pure; the text is built on first read.

import { APIM_KEY_ERRORS, APIM_QUOTA_ERRORS, APIM_TOKEN_ERRORS, GOOD_BOTS, WRITE_METHODS,
  isBrowser, isScanner, isScripted, classifier } from "./config.js";
import { ATTACK_GROUPS } from "./waf.js";
import { pyFull } from "./pyre.js";
import { GOOD_BOTS_SRC } from "./config.js";
import { timingShape } from "./motifs.js";
import { cmpStr, lower, upper, partition, pyStrip } from "./pystr.js";
import { fixed, fmtG, fmtThousands, pyRound, pyRoundInt, reprFloat, fromHex } from "./pyfmt.js";
import { strftime, utcParts } from "./pytime.js";
import TABLES from "./generated/tables.json" with { type: "json" };
import * as cisa from "./cisa.js";
import * as xmetrics from "./xmetrics.js";

export const NOVELTY_KINDS = new Set(["ip", "key", "user"]);
// ------------------------------------------------------------------------ batch popularity

/** What the live batch itself says about popularity (distinct entities, saturating at cap) */
export class BatchStats {
  constructor(routeEntities = new Map(), uaEntities = new Map(), cap = 64) {
    this.route_entities = routeEntities;
    this.ua_entities = uaEntities;
    this.cap = cap;
  }
  static fromAggs(aggs, cap = 64) {
    const acc = new BatchAcc(cap);
    for (const a of aggs) acc.add(a.kind, a.entity, batchRoutes(a), a.ok_ua_families);
    return acc.stats();
  }
  merge(other) {
    const cap = this.cap;
    for (const [mine, theirs] of [[this.route_entities, other.route_entities], [this.ua_entities, other.ua_entities]]) {
      for (const [k, n] of theirs) mine.set(k, Math.min(cap, (mine.get(k) || 0) + n));
    }
  }
  toDict() { return { route_entities: this.route_entities, ua_entities: this.ua_entities, cap: this.cap }; }
  static fromDict(d) {
    const m = (x) => (x instanceof Map ? new Map(x) : new Map(Object.entries(x || {})));
    return new BatchStats(m(d.route_entities), m(d.ua_entities), Math.trunc(d.cap ?? 64));
  }
}

export function batchRoutes(a) {
  const s = new Set();
  for (const r of a.ok_routes) {
    const i = r.indexOf("|");
    if (i >= 0) s.add(r.slice(i + 1));
  }
  return [...s].sort(cmpStr);
}

/** Distinct-entity counting for BatchStats, bounded per key */
export class BatchAcc {
  constructor(cap) { this.cap = cap; this.routes = new Map(); this.uas = new Map(); }
  add(kind, entity, routes, uas) {
    if (!NOVELTY_KINDS.has(kind)) return;
    for (const [table, keys] of [[this.routes, routes], [this.uas, uas]]) {
      for (const k of keys) {
        let s = table.get(k);
        if (s === undefined) table.set(k, s = new Set());
        if (s.size < this.cap) s.add(entity);
      }
    }
  }
  stats() {
    return new BatchStats(new Map([...this.routes].map(([k, v]) => [k, v.size])),
      new Map([...this.uas].map(([k, v]) => [k, v.size])), this.cap);
  }
}

// ------------------------------------------------------------------------------ constants

export const SEVERITY_WEIGHT = { 1: 2.0, 2: 4.0, 3: 6.0 };
export const KIND_NAMES = { ip: "Client", key: "API key", user: "User", net: "Network", origin: "Origin" };
const OTHER = "(other)";
export const SIGNAL_KINDS = [
  "new_client", "novel_route", "novel_host", "novel_api_operation", "novel_method",
  "novel_ua_family", "novel_ja4", "novel_network", "novel_country", "unusual_hour",
  "rare_route", "rare_ua", "rare_ja4",
  "machine_speed_crawl", "request_flood", "periodic_beacon", "failure_burst", "volume_spike",
  "path_enumeration", "sensitive_route_probe", "host_sweep", "waf_attack", "waf_bypass_success",
  "waf_rule_family_spread", "bot_manager", "credential_stuffing", "api_key_guessing",
  "token_abuse", "quota_exhaustion", "ip_churn_key", "id_enumeration", "large_response",
  "large_upload", "backend_errors", "scanner_ua", "scripted_client", "client_switch",
  "xff_mismatch", "sni_mismatch", "origin_bypass", "unusual_method", "tls_downgrade",
  "cache_bust", "payload_pattern", "distributed_scan", "distributed_stuffing",
  "waf_then_success", "threat_intel_ip", "agentic_tempo", "adaptive_mutation",
  "stage_progression", "aspnet_probe", "agent_ua", "cisa_ioc",
];
/** kind -> its bit in the store's uint64 signal column (BigInt) */
export const SIGNAL_BIT = Object.fromEntries(SIGNAL_KINDS.map((k, i) => [k, 1n << BigInt(i)]));
const ORDER = new Map(SIGNAL_KINDS.map((k, i) => [k, i]));
export const STOP_TOKENS = new Set(["status:2xx", "status:3xx", "route:GET /", "static", "cat:afd",
  "b:404:0", "b:4xx:0", "b:5xx:0", "b:waf:0", "b:burst:0"]);
export const NEVER_STOP_PREFIXES = ["sig:", "pillar:", "kind:", "waf:", "bot:"];
const HARD_MOTIF_STOP = new Set(["R", "R+", "F"]);
const MAX_TAGS_TOKENS = 10;
const GOOD_BOTS_FULL = pyFull(GOOD_BOTS_SRC, "i");
const LOG1P_QN = TABLES.log1p_qn.map(fromHex);
export const PER_CLIENT_SIGNALS = new Set(["id_enumeration", "large_response", "volume_spike", "failure_burst"]);

/** Signal {pillar, kind, severity, text, details, tags, refs} */
export function signal(pillar, kind, severity, text, details = [], tags = [], refs = []) {
  return { pillar, kind, severity, text, details: [...details], tags: [...tags], refs: [...refs] };
}
export const signalToDict = (s) => ({ pillar: s.pillar, kind: s.kind, severity: s.severity, text: s.text,
  details: [...s.details], tags: [...s.tags], refs: [...s.refs] });
export const signalFromDict = (d) => signal(d.pillar, d.kind, Math.trunc(Number(d.severity)), d.text ?? "",
  d.details || [], d.tags || [], d.refs || []);

/** One session's fingerprint; `text` is rendered on first read */
export class Fingerprint {
  constructor(sessionId, entity, display, kind, start, end, features, signals, tokens, text = null) {
    this.session_id = sessionId; this.entity = entity; this.display = display; this.kind = kind;
    this.start = start; this.end = end; this.features = features; this.signals = signals;
    this.tokens = tokens; this._text = text;
  }
  get text() {
    if (this._text === null || this._text === undefined) this._text = renderText(this);
    return this._text;
  }
  get max_severity() {
    let m = 0;
    for (const s of this.signals) if (s.severity > m) m = s.severity;
    return m;
  }
  get signal_bits() {
    let b = 0n;
    for (const s of this.signals) b |= SIGNAL_BIT[s.kind] ?? 0n;
    return b;
  }
  toDict() {
    return { session_id: this.session_id, entity: this.entity, display: this.display, kind: this.kind,
      start: this.start, end: this.end, features: this.features, signals: this.signals.map(signalToDict),
      text: this.text, tokens: this.tokens };
  }
  static fromDict(d) {
    return new Fingerprint(d.session_id, d.entity, d.display, d.kind, d.start, d.end, d.features || new Map(),
      (d.signals || []).map(signalFromDict), d.tokens instanceof Map ? new Map(d.tokens) : new Map(Object.entries(d.tokens || {})),
      d.text ?? null);
  }
}

// ------------------------------------------------------------------------------- helpers

/** the largest 2**j - 1 <= x (1 -> 1, 2 -> 1, 3 -> 3, 10 -> 7, 100 -> 63) */
export function qn(x) {
  const n = Math.trunc(x);
  if (n <= 0) return 0;
  let j = Math.floor(Math.log2(n + 1));
  while (2 ** (j + 1) <= n + 1) j++;
  while (2 ** j > n + 1) j--;
  return 2 ** j - 1;
}
/** math.log1p(qn(n)), from Python's libm (jsexport) */
function log1pQn(n) {
  const q = qn(n);
  return q === 0 ? 0.0 : LOG1P_QN[Math.round(Math.log2(q + 1))];
}
const bucket = (x) => String(Math.trunc(Math.log2(Math.max(0.0, x) + 1)));
/** fingerprint._tag: stripped (Python whitespace), lower-case, spaces as underscores */
const tagPy = (s) => lower(pyStrip(s)).replaceAll(" ", "_");
const routeTag = (method, route) => tagPy(`${method}_${route}`);
const pct = (n, d) => (d ? fixed(100.0 * n / d, 0) + "%" : "0%");
function more(xs, n = 3) {
  const head = xs.slice(0, n).join(", ");
  return head + (xs.length > n ? ` (+${xs.length - n} more)` : "");
}
const fmtTime = (ts) => strftime(ts, "%Y-%m-%d %H:%M UTC");
const sortStr = (xs) => [...xs].sort(cmpStr);
const sum = (xs, f) => { let s = 0; for (const x of xs) s += f(x); return s; };
const mget = (m, k, d = 0) => (m instanceof Map ? (m.has(k) ? m.get(k) : d) : (m && Object.hasOwn(m, k) ? m[k] : d));
const keysOf = (m) => (m instanceof Map ? [...m.keys()] : Object.keys(m || {}));
const sizeOf = (m) => (m instanceof Map ? m.size : Array.isArray(m) ? m.length : Object.keys(m || {}).length);
const ekey = (h, m, r) => h + "\u0000" + m + "\u0000" + r;

// ----------------------------------------------------------------------- the fingerprint

class Ctx {
  constructor(agg, cfg, profiles, batch, firstUse, cold = false) {
    this.agg = agg; this.cfg = cfg; this.profiles = profiles;
    this.profile = profiles ? profiles.get(agg.entity) ?? null : null;
    this.batch = batch; this.first_use = firstUse; this.kind = agg.kind;
    this.hist = this.profile ? this.profile.sessions : 0;
    this.novelty = NOVELTY_KINDS.has(agg.kind);
    // a targeted run without a baseline (splunk/DESIGN.md 22.12): no novelty signals, as "new"
    // is never claimed against an empty history. Popularity is unchanged.
    this.cold = cold;
    this.edges_by = new Map();
    this.sigs = [];
    this._br = null;
  }
  usable(name) { return this.profile !== null && !this.profile.isFull(name); }
  known(name, value) { return this.profile.has(name, value); }
  popularity(table, key) {
    const a = this.agg, cap = this.cfg.popularity_cap;
    let base = 0;
    if (this.first_use) base = this.first_use.count(table, key, [a.start, a.entity], a.entity);
    else if (this.profiles) base = this.profiles.popularity(table, key, a.entity);
    let extra = 0;
    const b = this.batch;
    if (b && table !== "ja4") {
      const d = table === "route" ? b.route_entities : b.ua_entities;
      const n = d.get(key) || 0;
      if (n) {
        if (this._br === null) this._br = new Set(batchRoutes(a));
        const mine = table === "route" ? this._br.has(key) : a.ok_ua_families.includes(key);
        extra = n - (mine && this.novelty ? 1 : 0);
      }
    }
    return Math.min(cap, base + Math.max(0, extra));
  }
  add(pillar, kind, sev, text, details = [], tags = [], refs = []) {
    const s = signal(pillar, kind, sev, text, details, tags, refs);
    this.sigs.push(s);
    return s;
  }
}

/** Pure; with firstUse, store-wide popularity is read as of this session from it */
export function fingerprintAgg(agg, profiles, cfg, batch = null, firstUse = null, { cold = false } = {}) {
  const c = new Ctx(agg, cfg, profiles, batch, firstUse, cold);
  for (const e of agg.edges) c.edges_by.set(ekey(e.host, e.method, e.route), e);
  counterSignals(c);
  novelty(c);
  edgeSignals(c);
  lateSignals(c);
  if (sharedAttributable(c)) c.sigs = c.sigs.filter((s) => !PER_CLIENT_SIGNALS.has(s.kind));
  const sigs = c.sigs.map((s, i) => [s, i]).sort((x, y) => (y[0].severity - x[0].severity) ||
    ((ORDER.get(x[0].kind) ?? 99) - (ORDER.get(y[0].kind) ?? 99)) || (x[1] - y[1])).map((x) => x[0]);
  const feats = featuresOf(agg, cfg, c.hist, { shared: sharedAttributable(c), goodBot: verifiedGoodBot(agg, cfg) });
  if (agg.xm) knownRoutes(c, feats);
  return new Fingerprint(agg.session_id, agg.entity, agg.display, agg.kind, agg.start, agg.end, feats, sigs,
    tokensOf(agg, sigs, feats.get("timing") || ""));
}

export const KNOWN_ROUTES_MAX = 64;

/** fingerprint._known_routes: C.12 known-route share and targeting (null without a baseline) */
function knownRoutes(c, feats) {
  const a = c.agg;
  const ready = !!c.profiles && c.profiles.established(a.start);
  feats.set("baseline_ready", ready);
  if (!ready) {
    feats.set("known_route_share", null);
    feats.set("targeting", null);
    return;
  }
  const need = Math.trunc(c.cfg.pop_min_entities);
  let n = 0, known = 0;
  for (const e of a.edges) {
    if (e.host === OTHER || e.static) continue;
    if (n >= KNOWN_ROUTES_MAX) break;
    n++;
    if (e.s404 < e.requests && c.popularity("route", `${e.method} ${e.route}`) >= need) known++;
  }
  feats.set("known_route_share", n ? pyRound(known / n, 3) : null);
  feats.set("targeting", xmetrics.targeting(n ? known : null, n, feats.get("nf_share")));
}

function sharedAttributable(c) {
  const a = c.agg, p = c.profile, cfg = c.cfg;
  if ((c.kind !== "key" && c.kind !== "user") || p === null || c.hist < cfg.min_history) return false;
  if (p.size("nets") <= cfg.stable_max_networks) return false;
  let n = 0;
  for (const v of a.ips.values()) n += v;
  return n >= a.requests;
}

// ------------------------------------------------------------------- counter-only signals

function verifiedGoodBot(a, cfg) {
  if (a.bots.size) return a.bots.size === 1 && a.bots.has("good");
  const fams = [...a.ua_families.keys()].filter((f) => f !== OTHER);
  if (!fams.length || !fams.every((f) => GOOD_BOTS_FULL.test(f))) return false;
  const ips = a.ips;
  if (!ips.size || ips.has(OTHER) || !cfg.good_bot_cidrs || !cfg.good_bot_cidrs.length) return false;
  const nets = classifier(cfg.good_bot_cidrs);
  for (const ip of ips.keys()) if (!nets.contains(ip)) return false;
  return true;
}

const s404 = (a) => sum(a.edges.filter((e) => !e.static), (e) => e.s404);

function counterSignals(c) {
  const a = c.agg, cfg = c.cfg;
  const n = Math.max(a.requests, 1);
  const kind = c.kind;
  const sustained = kind !== "origin" && a.routes_window >= cfg.crawl_window_routes;
  if (a.burst_routes >= cfg.crawl_routes || sustained) {
    const goodOnly = verifiedGoodBot(a, cfg);
    const text = a.burst_routes >= cfg.crawl_routes
      ? `${a.burst_routes} distinct paths within ${fmtG(cfg.burst_window)}s`
      : `${a.routes_window} distinct paths within ${fmtG(cfg.agentic_window)}s`;
    c.add("pace", "machine_speed_crawl", goodOnly ? 1 : 3, text + ": machine-speed crawl");
  }
  const s429 = sum(a.edges, (e) => e.s429);
  if (a.tempo >= cfg.flood_requests) {
    c.add("pace", "request_flood", 3, `${a.tempo} requests within ${fmtG(cfg.burst_window)}s: request flood`);
  } else if (a.requests >= cfg.flood_min_requests && s429 / n >= cfg.flood_429_ratio) {
    c.add("pace", "request_flood", 3, `${s429} of ${a.requests} requests throttled (429): request flood`, [], ["429"]);
  }
  if (a.fail_burst >= cfg.failure_burst) {
    const okLogin = a.edges.some((e) => e.login && e.login_ok);
    const s = c.add("pace", "failure_burst", okLogin ? 3 : 2,
      `${a.fail_burst} authorisation failures (401/403) within ${fmtG(cfg.failure_window)}s` +
      (okLogin ? "; a login then succeeded" : ""));
    if (okLogin) s.tags.push("success");
  }
  const p = c.profile;
  if (p !== null && c.hist >= cfg.min_history && p.max_requests &&
      a.requests >= cfg.volume_factor * p.max_requests && a.requests >= cfg.volume_min) {
    c.add("pace", "volume_spike", 2, `${a.requests} requests, ${fixed(a.requests / p.max_requests, 1)}x the largest ` +
      `earlier session (${p.max_requests})`);
  }
  if (kind === "net" && sizeOf(a.distributed)) {
    const mode = mget(a.distributed, "mode", "scan");
    const nets = mget(a.distributed, "networks", 0);
    const tgt = mget(a.distributed, "target", "");
    const k = mode === "stuffing" ? "distributed_stuffing" : "distributed_scan";
    c.add("pace", k, 3, `One of ${nets} networks hitting ${tgt} at the same time ` +
      `(${mode === "stuffing" ? "credential stuffing" : "scanning"})`, [tgt]);
  }
  if (kind !== "net" && kind !== "origin" && a.routes_window >= cfg.agentic_routes &&
      a.think_p50 <= cfg.agentic_think_s && a.static_requests / n <= cfg.agentic_static_max) {
    const tags = [];
    if (a.subsecond) tags.push("subsecond");
    if (!a.static_requests) tags.push("nostatic");
    if (a.apis.size) tags.push("api");
    c.add("pace", "agentic_tempo", 3, `${a.routes_window} distinct paths within ${fmtG(cfg.agentic_window)}s, ` +
      `median think time ${fixed(a.think_p50, 2)}s, ${pct(a.static_requests, n)} static: machine-speed tempo`, [], tags);
  }
  if (a.distinct_404_routes >= cfg.enum_404_routes ||
      (a.requests >= cfg.enum_min_requests && s404(a) / n >= cfg.enum_404_ratio)) {
    c.add("structure", "path_enumeration", 3, `404 on ${a.distinct_404_routes} distinct paths ` +
      `(${pct(s404(a), n)} of ${a.requests} requests): forced browsing`);
  }
  let nsens = 0;
  for (const v of a.sensitive.values()) nsens += v.length;
  if (nsens >= cfg.sensitive_probe_routes || a.sensitive_ok.length) {
    const fams = sortStr(a.sensitive.keys());
    let text = `Sensitive paths probed: ${more(fams)}`;
    if (a.sensitive_ok.length) text += `; ${a.sensitive_ok[0]} answered 2xx`;
    const tags = fams.map(tagPy);
    if (a.sensitive_ok.length) tags.push("success");
    c.add("structure", "sensitive_route_probe", 3, text,
      [...fams.map((f) => `${f}: ${a.sensitive.get(f).join(", ")}`), ...a.sensitive_ok], tags);
  }
  const attack = sortStr([...a.waf_groups.keys()].filter((g) => ATTACK_GROUPS.has(g)));
  if (attack.length) {
    const blocked = sum(a.edges, (e) => e.waf_blocked) > 0;
    const detection = [...a.waf_modes.keys()].some((m) => lower(m).startsWith("detect"));
    const tags = attack.map(tagPy);
    if (detection) tags.push("detection");
    c.add("structure", "waf_attack", blocked ? 3 : 2, `WAF matched ${more(attack)} on ` +
      `${sum(a.edges, (e) => e.waf_matched)} requests` + (blocked ? "" : " (not blocked)"), [], tags);
  }
  if (a.waf_through >= 1) {
    const tags = attack.map(tagPy);
    if (a.waf_through_ok) tags.push("ok");
    c.add("structure", "waf_bypass_success", 3, `${a.waf_through} requests matched an attack rule and still ` +
      "reached the origin" + (a.waf_through_ok ? ` (${a.waf_through_ok} answered 2xx)` : ""), [], tags);
  }
  const perGroup = new Map();
  for (const r of a.waf_rules.keys()) {
    const i = r.lastIndexOf("/");
    const g = i < 0 ? "" : r.slice(0, i), rid = i < 0 ? r : r.slice(i + 1);
    if (g) {
      if (!perGroup.has(g)) perGroup.set(g, new Set());
      perGroup.get(g).add(rid);
    }
  }
  const spread = sortStr([...perGroup].filter(([, ids]) => ids.size >= cfg.waf_family_rules).map(([g]) => g));
  if (spread.length) {
    c.add("structure", "waf_rule_family_spread", 3, `${Math.max(...spread.map((g) => perGroup.get(g).size))} ` +
      `distinct WAF rules in ${spread[0]}: payload variations`, [], spread.map(tagPy));
  }
  let bsev = 0, btag = [];
  if (a.bots.get("bad")) { bsev = 3; btag = ["bad"]; }
  else if (a.challenges.get("issued") && !a.challenges.get("pass")) { bsev = 2; btag = ["challenge"]; }
  else if (a.bots.get("unknown")) { bsev = 1; btag = ["unknown"]; }
  if (bsev) c.add("structure", "bot_manager", bsev, `Bot manager: ${btag[0]} bot`, [], btag);
  let kerr = 0, tsum = 0, qerr = 0;
  const terr = [];
  for (const [k, v] of a.errors) {
    if (APIM_KEY_ERRORS.has(k)) kerr += v;
    if (APIM_TOKEN_ERRORS.has(k)) { terr.push(k); tsum += v; }
    if (APIM_QUOTA_ERRORS.has(k)) qerr += v;
  }
  if (kerr >= cfg.key_guess_min) c.add("structure", "api_key_guessing", 3, `${kerr} invalid or missing API keys`);
  if (tsum >= cfg.key_guess_min) {
    const rs = sortStr(terr);
    c.add("structure", "token_abuse", 2, `${tsum} token errors: ${more(rs)}`, [], rs.map(tagPy));
  }
  if (qerr >= cfg.key_guess_min && NOVELTY_KINDS.has(kind)) {
    c.add("structure", "quota_exhaustion", 2, `${qerr} rate-limit or quota rejections`);
  }
  if (a.bytes_in >= cfg.large_upload_bytes && a.bytes_in >= cfg.upload_ratio * a.bytes_out) {
    c.add("structure", "large_upload", 2, `Sent ${fmtThousands(a.bytes_in)} bytes, received ` +
      `${fmtThousands(a.bytes_out)}: large upload`);
  }
  const fams = [...a.ua_families.keys()].filter((f) => f !== OTHER);
  const scanners = sortStr(fams.filter(isScanner));
  if (scanners.length) {
    c.add("structure", "scanner_ua", 3, `Scanner user agent: ${more(scanners)}`, [], scanners.map(tagPy));
  }
  const scripted = sortStr(fams.filter((f) => isScripted(f) && !isScanner(f)));
  const newScripted = scripted.filter((f) => !(c.usable("ua_families") && c.known("ua_families", f)));
  if (newScripted.length) {
    c.add("structure", "scripted_client", 1, `Scripted client: ${more(newScripted)}`, [], newScripted.map(tagPy));
  }
  if (kind === "ip") {
    const browsers = sortStr(fams.filter(isBrowser));
    if (browsers.length && scripted.length) {
      c.add("structure", "client_switch", 2, `Browser (${browsers[0]}) and scripted client (${scripted[0]}) ` +
        "in one session", [], [tagPy(browsers[0]), tagPy(scripted[0])]);
    }
    const xff = a.xff || new Map();
    const bog = Math.trunc(Number(mget(xff, "bogon", 0) || 0));
    const distinct = Math.trunc(Number(mget(xff, "client_ips", 0) || 0));
    if (bog || distinct >= cfg.xff_rotate) {
      const tags = [...(bog ? ["bogon"] : []), ...(distinct >= cfg.xff_rotate ? ["rotating"] : [])];
      c.add("structure", "xff_mismatch", 2, `Forwarded client address spoofed (${distinct} distinct` +
        (bog ? `, ${bog} private` : "") + ")", [...(mget(xff, "examples", []) || [])].slice(0, 5), tags);
    }
  }
  if (a.sni_mismatch > 0) {
    c.add("structure", "sni_mismatch", 3, `${a.sni_mismatch} requests with a TLS SNI different from the Host header`);
  }
  if (c.profiles && a.direct.size) {
    const sites = sortStr([...a.direct.keys()].filter((s) => c.profiles.fronted(s)));
    if (sites.length) {
      c.add("structure", "origin_bypass", 3, `${sum(sites, (s) => a.direct.get(s))} requests straight to ` +
        `${more(sites)}, which is normally reached only through Front Door / APIM`, [], sites.map(tagPy));
    }
  }
  if (a.unusual_methods.size) {
    let ms = sortStr([...a.unusual_methods.keys()].filter((m) => m !== OTHER));
    if (!ms.length) ms = sortStr(a.unusual_methods.keys());
    c.add("structure", "unusual_method", 2, `Unusual HTTP methods: ${more(ms)}`, [], ms.map(tagPy));
  }
  if (a.old_tls > 0 || a.http10_browser > 0) {
    const tags = [...(a.old_tls ? ["tls1.0"] : []), ...(a.http10_browser ? ["http1.0"] : [])];
    c.add("structure", "tls_downgrade", 1, `Old protocol: ${a.old_tls} requests on TLS 1.0/1.1, ` +
      `${a.http10_browser} browser requests on HTTP/1.0`, [], tags);
  }
  let miss = 0, judged = 0;
  for (const [k, v] of a.cache) {
    const ku = upper(k);
    if (ku.includes("MISS")) { miss += v; judged += v; }
    else if (ku.includes("HIT")) judged += v;
  }
  if (judged >= cfg.cache_bust_min && miss / judged >= cfg.cache_bust_ratio) {
    const qsets = sum(a.edges, (e) => e.qkey_sets);
    if (qsets / n >= cfg.cache_bust_qkey_ratio) {
      c.add("structure", "cache_bust", 2, `${pct(miss, judged)} cache misses with ${qsets} distinct query ` +
        "shapes: cache busting");
    }
  }
  if (a.payloads.size) {
    let npay = 0;
    for (const v of a.payloads.values()) npay += v;
    const unseen = !a.waf_actions.size || ["apim", "app"].some((k) => a.categories.has(k));
    if (unseen) {
      const kinds = sortStr([...a.payloads.keys()].filter((k) => k !== OTHER));
      c.add("structure", "payload_pattern", a.s5xx_after_attack > 0 ? 3 : 2, `${npay} requests carry injection ` +
        `markers (${more(kinds)}) where no WAF judged them`, [], kinds.map(tagPy));
    }
  }
  if (a.waf_then_success.length) {
    const w = a.waf_then_success[0];
    const g = (o, k) => (o instanceof Map ? o.get(k) : o[k]);
    const str = (v) => (v === undefined || v === null ? "None" : typeof v === "number" ? reprFloat(v) : String(v));
    c.add("structure", "waf_then_success", 3, `Blocked by the WAF on ${str(g(w, "blocked_on"))}, then ` +
      `${str(g(w, "route"))} succeeded on ${str(g(w, "ok_on"))} ${str(g(w, "after_s"))}s later`,
      a.waf_then_success.map((x) => `${str(g(x, "route"))} ${str(g(x, "blocked_on"))} -> ${str(g(x, "ok_on"))}`));
  }
  if (a.threat.length) {
    c.add("structure", "threat_intel_ip", 3, `Threat-intel match: ${more([...a.threat])}`, [...a.threat]);
  }
  if (a.mutation_routes >= cfg.mutation_min_routes && a.moved_on >= 1) {
    const tags = [];
    if (a.mutation_methods) tags.push("methods");
    if (a.mutation_encoded) tags.push("encoding");
    tags.push("moved_on");
    if (a.mutation_through) tags.push("through");
    c.add("structure", "adaptive_mutation", a.mutation_through > 0 ? 3 : 2, `Retried ${a.mutation_routes} paths ` +
      `with up to ${a.mutation_max} variations after failures, then moved on (${a.moved_on})`,
      [...a.mutation_examples], tags);
  }
  const st = a.stages || new Map();
  if (st.size >= 3 && (st.has("exploit") || st.has("post")) && a.stage_order_ok) {
    const firsts = [...st.values()].map((v) => Number(v[0]));
    const t0 = st.has("recon") ? Number(st.get("recon")[0]) : Math.min(...firsts);
    if (Math.max(...firsts) - t0 <= cfg.stage_window) {
      const names = ["recon", "probe", "exploit", "post"].filter((s) => st.has(s));
      const tags = [...names];
      if (st.has("recon") && st.has("exploit") && Number(st.get("exploit")[0]) - t0 < 600) tags.push("fast");
      c.add("structure", "stage_progression", 3, "Attack stages in order: " +
        names.map((s) => `${s} +${fixed(Number(st.get(s)[0]) - a.start, 0)}s`).join(" > "), [], tags);
    }
  }
  const asp = a.aspnet || new Map();
  const okRoutes = a.sensitive_ok.map((x) => { const i = x.indexOf(" "); return i < 0 ? x : x.slice(i + 1); });
  const aspSensOk = ["aspnet_diag", "aspnet_internal"].some((f) => okRoutes.some((r) => (a.sensitive.get(f) || []).includes(r)));
  if (a.aspnet_routes >= cfg.aspnet_min_routes || (asp.get("tilde") || 0) >= cfg.tilde_min || a.viewstate_500 > 0) {
    const kinds = sortStr([...asp.keys()].filter((k) => k !== OTHER));
    const sev = a.viewstate_ok_after_500 > 0 || aspSensOk ? 3 : 2;
    c.add("structure", "aspnet_probe", sev, `ASP.NET / IIS probing on ${a.aspnet_routes} paths (${more(kinds)})` +
      (a.viewstate_500 ? `; ${a.viewstate_500} ViewState posts answered 500` : ""), [], kinds.map(tagPy));
  }
  if (a.agent_ua.length) {
    c.add("structure", "agent_ua", 3, `User agent claims an agent framework: ${more(a.agent_ua)} ` +
      "(client-written; not attribution)", [], a.agent_ua.map(tagPy));
  }
  if (a.cisa) cisaSignal(c, a.cisa);
}

/** cisa_ioc (DESIGN.md 26.5): severity 3 strong, 2 medium, 1 weak or authorized. The text names
 * categories and roles, never indicator values (they reach prompts). */
function cisaSignal(c, d) {
  const st = cisa.summaryStrength(d);
  const sev = d.authorized ? 1 : st === "strong" ? 3 : st === "medium" ? 2 : 1;
  const cats = Object.keys(d.cats).sort(cmpStr);
  const rule = d.ids.length ? d.ids[0].split(":")[0].slice(1) : "";
  let text = `CISA ARTEX indicators (rule ${rule}): ` + cats.join(", ");
  const roles = ["ip attributed", "ip shared egress", "ip claimed"].filter((n, i) => d.roles[i]);
  if (roles.length) text += "; " + roles.join(", ");
  if (d.authorized) text += "; authorized testing";
  if (cisa.claimOnly(cats)) text += cisa.CLAIM_NOTE;
  const tags = cats.map((x) => `cisa:${x}`).concat([`cisa:${st}`]);
  // no role tags when authorized: an authorized test never satisfies the pattern on its address alone
  if (d.authorized) tags.push("cisa:authorized");
  else tags.push(...["cisa:ip_attributed", "cisa:ip_shared", "cisa:ip_claimed"].filter((t, i) => d.roles[i]));
  c.add("structure", "cisa_ioc", sev, text, [...d.ids], tags, cisa.catalogueRefs(d));
}

// ------------------------------------------------------------------------------- novelty

function splitRoute(r) {
  const [host, , mr] = partition(r, "|");
  const [method, , route] = partition(mr, " ");
  return [host, method, route];
}

function novelty(c) {
  const a = c.agg, cfg = c.cfg, kind = c.kind;
  if (!c.novelty || c.cold) return;
  const p = c.profile;
  if (c.hist < cfg.min_history) {
    c.add("novelty", "new_client", 1, `New ${lower(KIND_NAMES[kind] ?? kind)}: ${c.hist} earlier sessions`, [], [kind]);
  } else {
    if (c.usable("routes")) {
      const nov = a.ok_routes.filter((r) => !c.known("routes", r));
      if (nov.length) {
        let sev = 2;
        const tags = [], shown = [];
        for (const r of nov) {
          const [host, method, route] = splitRoute(r);
          const mr = partition(r, "|")[2];
          const e = c.edges_by.get(ekey(host, method, route));
          if (e !== undefined && (e.sensitive || (WRITE_METHODS.has(method) && e.script))) sev = 3;
          if (tags.length < 5) { tags.push(routeTag(method, route)); shown.push(mr); }
        }
        c.add("novelty", "novel_route", sev, `${nov.length} routes this client never used successfully before: ` +
          more(shown), nov.slice(0, 20), tags);
      }
    }
    if (c.usable("hosts")) {
      const nov = a.ok_hosts.filter((h) => !c.known("hosts", h));
      if (nov.length) c.add("novelty", "novel_host", 2, `New hosts: ${more(nov)}`, [], nov.slice(0, 5).map(tagPy));
    }
    if (c.usable("apis")) {
      const nov = a.ok_apis.filter((x) => !c.known("apis", x));
      if (nov.length) {
        const writes = new Set(a.edges.filter((e) => e.api && WRITE_METHODS.has(e.method)).map((e) => `${e.api}/${e.operation}`));
        c.add("novelty", "novel_api_operation", nov.some((x) => writes.has(x)) ? 3 : 2,
          `New API operations: ${more(nov)}`, [], nov.slice(0, 5).map(tagPy));
      }
    }
    if (c.usable("methods")) {
      const nov = a.ok_methods.filter((m) => !c.known("methods", m));
      if (nov.length) {
        c.add("novelty", "novel_method", nov.some((m) => m === "PUT" || m === "PATCH" || m === "DELETE") ? 2 : 1,
          `New HTTP methods: ${more(nov)}`, [], nov.map(tagPy));
      }
    }
    if (c.usable("ua_families")) {
      const nov = sortStr([...a.ua_families.keys()].filter((f) => f !== OTHER && !c.known("ua_families", f)));
      if (nov.length) {
        c.add("novelty", "novel_ua_family", kind === "ip" ? 1 : 2, `New client software: ${more(nov)}`, [],
          nov.slice(0, 5).map(tagPy));
      }
    }
    if (c.usable("ja4s")) {
      const nov = sortStr([...a.ja4s.keys()].filter((j) => j !== OTHER && !c.known("ja4s", j)));
      if (nov.length) c.add("novelty", "novel_ja4", kind === "ip" ? 1 : 2, `New TLS fingerprints: ${more(nov)}`);
    }
    if (kind === "key" || kind === "user") {
      if (c.usable("nets") && p.size("nets") <= cfg.stable_max_networks) {
        const nov = sortStr([...a.nets.keys()].filter((x) => x !== OTHER && !c.known("nets", x)));
        if (nov.length) c.add("novelty", "novel_network", 2, `New networks: ${more(nov)}`, [], nov.slice(0, 5).map(tagPy));
      }
      if (a.countries.size && c.usable("countries")) {
        const nov = sortStr([...a.countries.keys()].filter((x) => x !== OTHER && !c.known("countries", x)));
        if (nov.length) c.add("novelty", "novel_country", 2, `New countries: ${more(nov)}`, [], nov.map(tagPy));
      }
      const hours = [...p.set("hours")].map((h) => parseInt(h, 10)).sort((x, y) => x - y);
      if (hours.length) {
        const h = utcParts(a.start).hour;
        const d = Math.min(...hours.map((x) => Math.min(Math.abs(h - x), 24 - Math.abs(h - x))));
        if (d > 1) {
          const hh = String(h).padStart(2, "0");
          c.add("novelty", "unusual_hour", 1, `Active at ${hh}:00 UTC, outside its usual hours`, [], [hh]);
        }
      }
    }
  }
  if (!c.profiles || !c.profiles.established(a.start)) return;
  const rareMax = cfg.rare_max_entities;
  const seen = new Map();
  for (const r of a.ok_routes) {
    const mr = partition(r, "|")[2];
    const [h, m, rt] = splitRoute(r);
    const e = c.edges_by.get(ekey(h, m, rt));
    seen.set(mr, (seen.get(mr) || 0) + (e !== undefined ? e.requests : 0));
  }
  const rare = [], tags = [];
  let sev = 2;
  const own = new Map();
  if (c.usable("routes")) {
    for (const r of a.ok_routes) {
      const mr = partition(r, "|")[2];
      own.set(mr, own.get(mr) || c.known("routes", r));
    }
  }
  for (const mr of sortStr(seen.keys())) {
    if (seen.get(mr) < cfg.rare_route_min_requests || own.get(mr)) continue;
    if (c.popularity("route", mr) <= rareMax) {
      rare.push(mr);
      const [method, , route] = partition(mr, " ");
      if (WRITE_METHODS.has(method) && a.edges.some((e) => e.method === method && e.route === route && e.script)) sev = 3;
      if (tags.length < 5) tags.push(routeTag(method, route));
    }
  }
  if (rare.length) {
    c.add("novelty", "rare_route", sev, `${rare.length} routes almost no other client uses: ${more(rare)}`,
      rare.slice(0, 20), tags);
  }
  const rareUa = sortStr([...a.ua_families.keys()].filter((f) => f !== "none" && f !== OTHER &&
    c.popularity("ua", f) <= rareMax));
  if (rareUa.length) c.add("novelty", "rare_ua", 1, `Rare client software: ${more(rareUa)}`, [], rareUa.slice(0, 5).map(tagPy));
  const rareJ = sortStr([...a.ja4s.keys()].filter((j) => j !== OTHER && c.popularity("ja4", j) <= rareMax));
  if (rareJ.length) c.add("novelty", "rare_ja4", 1, `Rare TLS fingerprint: ${more(rareJ)}`);
}

// -------------------------------------------------------------------- edge-walk signals

// 200-answer credential guessing (design 0.1.7 R33)
export const LOGIN_REPEAT_MIN = 30, LOGIN_REPEAT_IV_MAX = 10, LOGIN_REPEAT_SIZE_PCT = 105;

function edgeSignals(c) {
  const a = c.agg, cfg = c.cfg, kind = c.kind;
  const routeHosts = new Map();
  const beacon = [], idenum = [];
  let loginFailed = 0, loginOk = 0, backend = 0;
  const beaconOk = kind !== "net" && kind !== "origin";
  const routesUsable = c.usable("routes");
  for (const e of a.edges) {
    if (e.host === OTHER) continue;
    loginFailed += e.login_failed;
    loginOk += e.login_ok;
    backend += e.s5xx + e.s0;
    if (e.static) continue;
    if (e.route !== "/") {
      const k = `${e.method} ${e.route}`;
      if (!routeHosts.has(k)) routeHosts.set(k, []);
      routeHosts.get(k).push(e);
    }
    if (beaconOk && e.requests >= cfg.beacon_min && e.iv_mean >= cfg.beacon_min_iv &&
        e.iv_cv !== null && e.iv_cv !== undefined && e.iv_cv <= cfg.beacon_cv) {
      const key = `${e.host}|${e.method} ${e.route}`;
      if (!(routesUsable && c.known("routes", key))) {
        const pop = c.popularity("route", `${e.method} ${e.route}`);
        if (!(pop >= cfg.popular_route_entities && e.ok / e.requests >= 0.9)) beacon.push(e);
      }
    }
    if (e.distinct_ids >= cfg.id_enum_ids) {
      const mix = (e.s2xx > 0) + (e.s401_403 > 0) + (e.s404 > 0);
      if (mix >= 2 || e.ids_monotonic) idenum.push(e);
    }
  }
  if (beacon.length) {
    const e = beacon[0];
    c.add("pace", "periodic_beacon", 3, `${e.method} ${e.route} every ${fixed(e.iv_mean, 0)}s (${e.requests} times, ` +
      `variation ${fixed(100 * (e.iv_cv || 0), 0)}%): beacon or web-shell polling`,
      beacon.map((x) => `${x.method} ${x.route} iv=${fixed(x.iv_mean, 1)}s`),
      [routeTag(e.method, e.route), `iv:${Math.trunc(e.iv_mean)}`]);
  }
  const nhosts = (es) => new Set(es.map((x) => x.host)).size;
  const sweep = [...routeHosts.keys()].filter((r) => nhosts(routeHosts.get(r)) >= cfg.host_sweep_hosts)
    .sort((x, y) => (routeHosts.get(y).length - routeHosts.get(x).length) || cmpStr(x, y));
  if (sweep.length) {
    const es = routeHosts.get(sweep[0]);
    const req = sum(es, (x) => x.requests);
    const most404 = sum(es, (x) => x.s404) * 2 > req;
    const [m, , rt] = partition(sweep[0], " ");
    c.add("structure", "host_sweep", most404 ? 3 : 2, `${sweep[0]} requested on ${nhosts(es)} hosts: host sweep`, [],
      [routeTag(m, rt)]);
  }
  const attempts = loginFailed + loginOk;
  if (attempts >= cfg.stuffing_min && loginFailed / attempts >= cfg.stuffing_fail_ratio) {
    const s = c.add("structure", "credential_stuffing", 3, `${attempts} login attempts, ${pct(loginFailed, attempts)} failed` +
      (loginOk ? `; ${loginOk} succeeded` : ""));
    if (loginOk) s.tags.push("success");
  } else if (attempts >= cfg.stuffing_min && !loginFailed) {
    // design 0.1.7 R33: credential guessing against a sign-in that answers every failure with
    // 200 - many POSTs to one login route at machine pace, every answer 2xx and of a
    // near-constant size. Status-inferred support for credential_stuffing.
    for (const e of a.edges) {
      const n = e.requests;
      if (e.host !== OTHER && e.login && e.method === "POST" && n >= LOGIN_REPEAT_MIN && e.login_failed === 0 &&
          e.s2xx * 10 >= n * 9 && e.max_bytes_out * n * 100 <= e.bytes_out * LOGIN_REPEAT_SIZE_PCT &&
          e.last - e.first <= LOGIN_REPEAT_IV_MAX * (n - 1)) {
        c.add("structure", "credential_stuffing", 2,
          `${n} sign-in POSTs to ${e.route} answered 2xx with a near-constant ` +
          "response size at machine pace: password guessing against a sign-in " +
          "that answers failures with 200 (status-inferred)", [],
          ["login_post_repeat", routeTag(e.method, e.route)]);
        break;
      }
    }
  }
  if (idenum.length) {
    const e = idenum[0];
    const tags = [routeTag(e.method, e.route)];
    if (e.ids_monotonic) tags.push("monotonic");
    c.add("structure", "id_enumeration", 3, `${e.distinct_ids} distinct ids on ${e.method} ${e.route}` +
      (e.ids_monotonic ? " in increasing order" : "") + ": object enumeration", [...e.ids_sample], tags);
  }
  const n = Math.max(a.requests, 1);
  for (const [k, v] of a.errors) if (k.startsWith("Origin")) backend += v;
  const after = a.s5xx_after_attack >= cfg.backend_error_min;
  if (backend >= cfg.backend_error_min && (after || backend / n >= cfg.backend_error_ratio)) {
    let sev = a.s5xx_after_attack > 0 ? 3 : 2;
    if (kind === "origin") sev = Math.min(sev, 2);
    c.add("structure", "backend_errors", sev, `${backend} server errors or failed origin calls (${pct(backend, n)})` +
      (a.s5xx_after_attack ? "; after attack requests (possible exploitation; a 5xx is not proof)" : ""));
  }
}

function lateSignals(c) {
  const a = c.agg, cfg = c.cfg, kind = c.kind;
  const have = new Set(c.sigs.map((s) => s.kind));
  const p = c.profile;
  if ((kind === "key" || kind === "user") && [...a.nets.keys()].filter((x) => x !== OTHER).length >= cfg.key_ip_churn) {
    if (p === null || c.hist === 0 || p.size("nets") <= cfg.stable_max_networks) {
      c.add("structure", "ip_churn_key", have.has("novel_ua_family") ? 3 : 2,
        `Used from ${a.nets.size} different networks in one session`);
    }
  }
  let big = a.bytes_out >= cfg.large_response_bytes;
  if (!big && p !== null && c.hist >= cfg.min_history && p.max_bytes_out &&
      a.bytes_out >= cfg.large_response_factor * p.max_bytes_out && a.bytes_out >= 1_000_000) big = true;
  if (big) {
    const sev = have.has("waf_attack") || have.has("id_enumeration") || a.sensitive_ok.length ? 3 : 2;
    c.add("structure", "large_response", sev, `Received ${fmtThousands(a.bytes_out)} bytes: large download`);
  }
}

// ------------------------------------------------------------------- features and tokens

const byCountDesc = (m) => [...m].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0]));
const sortedMap = (m) => new Map([...m].sort((x, y) => cmpStr(x[0], y[0])));

/** the features dict (a Map, Python key order) */
export function featuresOf(agg, cfg, history = 0, { shared = false, goodBot = false } = {}) {
  const a = agg;
  const edges = a.edges.filter((e) => e.host !== OTHER);
  const ok = sum(edges, (e) => e.ok);
  const top = edges.slice(0, 8).map((e) => `${e.method} ${e.route} x${e.requests}`);
  const stages = new Map([...(a.stages || new Map())].sort((x, y) => cmpStr(x[0], y[0]))
    .map(([s, v]) => [s, pyRound(Number(v[0]) - a.start, 3)]));
  const f = new Map([
    ["requests", a.requests],
    ["duration_s", pyRound(a.end - a.start, 3)],
    ["distinct_routes", a.distinct_routes],
    ["distinct_hosts", a.hosts.size],
    ["ok_ratio", a.requests ? pyRound(ok / a.requests, 4) : 0.0],
    ["s4xx", sum(edges, (e) => e.s4xx)], ["s404", sum(edges, (e) => e.s404)],
    ["s401_403", sum(edges, (e) => e.s401_403)], ["s429", sum(edges, (e) => e.s429)],
    ["s5xx", sum(edges, (e) => e.s5xx)],
    ["waf_matched", sum(edges, (e) => e.waf_matched)],
    ["waf_blocked", sum(edges, (e) => e.waf_blocked)],
    ["bytes_in", a.bytes_in], ["bytes_out", a.bytes_out],
    ["burst_routes", a.burst_routes], ["tempo", a.tempo],
    ["top_routes", top],
    ["top_hosts", byCountDesc(a.hosts).slice(0, 3).map(([h]) => h)],
    ["status_classes", sortedMap(a.status_classes)],
    ["ua_families", sortedMap(a.ua_families)],
    ["categories", sortedMap(a.categories)],
    ["ips", new Map(byCountDesc(a.ips).slice(0, 10))],
    ["nets", new Map(byCountDesc(a.nets).slice(0, 10))],
    ["history_sessions", history],
    ["timing", timingShape(a, cfg)],
    ["think_p50", a.think_p50], ["period_s", a.period_s], ["jitter_s", a.jitter_s],
    ["routes_window", a.routes_window],
    ["motifs", a.motifs.slice(0, 3).map((m) => m[0])],
    ["step_head", a.step_head],
    ["stages", stages],
    ["mutation_examples", [...a.mutation_examples]],
  ]);
  const met = xmetrics.metrics(a, cfg, { shared, goodBot });
  if (met !== null) for (const [k, v] of met) f.set(k, v);
  if (a.bots.size) f.set("bots", sortedMap(a.bots));
  if (a.kind === "net") f.set("targets", sortedMap(a.targets));
  return f;
}

/** The weighted token bag (a Map, accumulated in Python's order) */
export function tokensOf(agg, signals, timing = "") {
  const a = agg;
  const t = new Map();
  const add = (tok, w) => t.set(tok, (t.get(tok) || 0.0) + w);
  for (const s of signals) {
    const w = SEVERITY_WEIGHT[s.severity] ?? 2.0;
    add("sig:" + s.kind, w);
    add("pillar:" + s.pillar, w / 2);
    for (const tg of s.tags.slice(0, MAX_TAGS_TOKENS)) add(`sig:${s.kind}:${tg}`, w / 2);
  }
  add("kind:" + a.kind, 2.0);
  const routes = new Map();
  let anyStatic = false;
  for (const e of a.edges) {
    if (e.host === OTHER) continue;
    if (e.static) { anyStatic = true; continue; }
    const k = `${e.method} ${e.route}`;
    routes.set(k, (routes.get(k) || 0) + e.requests);
  }
  for (const [k, n] of byCountDesc(routes).slice(0, 30)) add("route:" + k, 1.0 + log1pQn(n));
  for (const [h, n] of sortedMap(a.hosts)) if (h !== OTHER) add("host:" + h, 0.5 + 0.5 * log1pQn(n));
  const apisSeen = new Set();
  for (const [x, n] of sortedMap(a.apis)) {
    if (x === OTHER) continue;
    const api = partition(x, "/")[0];
    if (!apisSeen.has(api)) { apisSeen.add(api); add("api:" + api, 1.0); }
    add("op:" + x, 0.5 + 0.5 * log1pQn(n));
  }
  for (const sc of sortStr(a.status_classes.keys())) if (sc !== OTHER) add("status:" + sc, 0.5);
  for (const [r, n] of sortedMap(a.errors)) if (r !== OTHER) add("err:" + r, 0.5 + 0.5 * log1pQn(n));
  for (const g of sortStr(a.waf_groups.keys())) if (g !== OTHER) add("waf:" + g, 2.0);
  for (const r of sortStr(a.waf_rules.keys())) if (r !== OTHER) add("waf:rule:" + r.slice(r.lastIndexOf("/") + 1), 0.5);
  for (const m of sortStr(a.waf_modes.keys())) if (m !== OTHER) add("waf:mode:" + lower(m), 0.5);
  for (const b of sortStr(a.bots.keys())) if (b !== OTHER) add("bot:" + b, 1.0);
  let scripted = false;
  for (const f of sortStr(a.ua_families.keys())) {
    if (f === OTHER) continue;
    add("ua:" + f, 1.0);
    scripted = scripted || isScripted(f);
  }
  if (scripted) add("scripted", 1.0);
  for (const j of sortStr(a.ja4s.keys())) if (j !== OTHER) add("ja4:" + j, 1.0);
  for (const cc of sortStr(a.countries.keys())) if (cc !== OTHER) add("country:" + cc, 1.0);
  for (const asn of sortStr(a.asns.keys())) if (asn !== OTHER) add("asn:" + (asn.startsWith("AS") ? asn.slice(2) : asn), 0.5);
  if (a.kind === "key" || a.kind === "user" || a.kind === "net") {
    for (const [ip] of byCountDesc(a.ips).slice(0, 10)) if (ip !== OTHER) add("ip:" + ip, 0.15);
  }
  let nq = 0;
  for (const e of a.edges) {
    if (nq >= 10) break;
    if (e.query_keys && e.query_keys.length) { add("qkeys:" + e.query_keys.join(","), 0.3); nq++; }
  }
  for (const cat of sortStr(a.categories.keys())) if (cat !== OTHER) add("cat:" + cat, 0.5);
  let nm = 0;
  for (const m of a.motifs) {
    if (nm >= 3) break;
    if (m && m.length && !HARD_MOTIF_STOP.has(m[0])) { add("motif:" + m[0], 0.5); nm++; }
  }
  if (timing) add("timing:" + timing, 0.5);
  if ((a.stages || new Map()).size >= 2) for (const s of sortStr(a.stages.keys())) add("stage:" + s, 0.5);
  for (const k of sortStr((a.aspnet || new Map()).keys())) if (k !== OTHER) add("aspnet:" + k, 1.0);
  if (anyStatic) add("static", 0.3);
  const e404 = sum(a.edges, (e) => e.s404), e4xx = sum(a.edges, (e) => e.s4xx), e5xx = sum(a.edges, (e) => e.s5xx);
  const ewaf = sum(a.edges, (e) => e.waf_matched);
  for (const [name, x] of [["req", a.requests], ["routes", a.distinct_routes], ["404", e404], ["4xx", e4xx],
    ["5xx", e5xx], ["waf", ewaf], ["out", a.bytes_out / 10_000], ["burst", a.burst_routes]]) {
    add(`b:${name}:${bucket(x)}`, 1.0);
  }
  return t;
}

const fget = (f, k, d) => (f instanceof Map ? (f.has(k) ? f.get(k) : d) : (f && Object.hasOwn(f, k) ? f[k] : d));
const entries = (m) => (m instanceof Map ? [...m] : Object.entries(m || {}));
/** Python str() of a number read back from features (ints print as ints) */
const numStr = (v) => (typeof v === "number" && !Number.isInteger(v) ? reprFloat(v) : String(v));

/** Section 10.4's text: Key Signals first, then the session summary */
export function renderText(fp) {
  const f = fp.features;
  const sig = fp.signals.map((s) => s.text).join(" | ") || "none";
  const dur = pyRoundInt(fp.end - fp.start);
  const hosts = (fget(f, "top_hosts", []) || []).join(", ") || "no host";
  const routes = (fget(f, "top_routes", []) || []).slice(0, 5).join("; ");
  const classes = entries(fget(f, "status_classes", new Map())).map(([k, v]) => `${k} ${numStr(v)}`).join(", ") || "none";
  const uas = entries(fget(f, "ua_families", new Map())).map(([k]) => k).join(", ") || "no user agent";
  let out = `Key Signals: ${sig} . Session Summary: ${KIND_NAMES[fp.kind] ?? fp.kind} ` +
    `${fp.display} active from ${fmtTime(fp.start)} for ${dur}s. ${numStr(fget(f, "requests", 0))} ` +
    `requests to ${hosts} (${routes}). Status ${classes}. WAF ${numStr(fget(f, "waf_matched", 0))}/` +
    `${numStr(fget(f, "waf_blocked", 0))}. ${uas}. Sent ${numStr(fget(f, "bytes_in", 0))}, received ` +
    `${numStr(fget(f, "bytes_out", 0))}.`;
  const timing = fget(f, "timing", "");
  if (fget(f, "step_head", "") || timing) {
    let per = "";
    if (fget(f, "period_s", 0)) per = `, period ${fixed(fget(f, "period_s", 0), 1)}s ± ${fixed(fget(f, "jitter_s", 0.0), 1)}s`;
    out += ` Sequence ${fget(f, "step_head", "") || "-"} (${timing || "steady"}${per}).`;
  }
  const st = entries(fget(f, "stages", new Map()) || new Map());
  if (st.length) {
    out += " Stages " + st.sort((x, y) => (x[1] - y[1]) || cmpStr(x[0], y[0]))
      .map(([k, v]) => `${k} +${fixed(v, 0)}s`).join(", ") + ".";
  }
  return out;
}

// ------------------------------------------------------------------------------ stop-list

/** Tokens in more than stop_df of the baseline sessions (except signal prefixes), sorted */
export function learnStopTokens(df, sessions, cfg) {
  if (sessions < cfg.stop_min_sessions) return [];
  const lim = cfg.stop_df * sessions;
  const out = [];
  for (const [t, n] of df) if (n > lim && !NEVER_STOP_PREFIXES.some((p) => t.startsWith(p))) out.push(t);
  return out.sort(cmpStr);
}

/** Add one session's tokens (each once) to a document-frequency Map */
export function docFreq(df, tokens) {
  for (const k of tokens.keys()) df.set(k, (df.get(k) || 0) + 1);
}
