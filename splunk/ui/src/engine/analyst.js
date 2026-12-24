// analyst.py, the heuristic backend: offline, deterministic triage of every anomaly from its key
// signals, patterns and campaign (risk factors that add up to the score, verdict, MITRE ATT&CK
// techniques, catalogue ids and concrete Azure actions). The Claude backend is Python-only.

import { finishClassification } from "./classify.js";
import { adjust as adjustRollups } from "./rollup.js";
import { finish as finishIps } from "./ipstats.js";
import { STAGE_IDS, signalIds } from "./catalogue.js";
import { pyre } from "./pyre.js";
import { cmpStr, pyStrip } from "./pystr.js";
import { CLAIM_NOTE, claimOnly } from "./cisa.js";
import { reprFloat } from "./pyfmt.js";

export const DEFAULT_CAMPAIGN_MIN_KEYS = 2;
export const TYPE_ORDER = ["CAMPAIGN", "CLUSTER", "OUTLIER", "PATTERN"];

export const MITRE = {
  T1059: "Command and Scripting Interpreter",
  "T1071.001": "Application Layer Protocol: Web Protocols",
  T1078: "Valid Accounts",
  "T1078.004": "Valid Accounts: Cloud Accounts",
  "T1087.004": "Account Discovery: Cloud Account",
  T1090: "Proxy",
  "T1090.002": "Proxy: External Proxy",
  "T1090.004": "Proxy: Domain Fronting",
  "T1098.001": "Account Manipulation: Additional Cloud Credentials",
  "T1098.003": "Account Manipulation: Additional Cloud Roles",
  T1110: "Brute Force",
  "T1110.003": "Brute Force: Password Spraying",
  "T1110.004": "Brute Force: Credential Stuffing",
  T1119: "Automated Collection",
  T1190: "Exploit Public-Facing Application",
  T1213: "Data from Information Repositories",
  T1498: "Network Denial of Service",
  "T1499.002": "Endpoint Denial of Service: Service Exhaustion Flood",
  "T1499.003": "Endpoint Denial of Service: Application Exhaustion Flood",
  "T1505.003": "Server Software Component: Web Shell",
  T1526: "Cloud Service Discovery",
  "T1550.001": "Use Alternate Authentication Material: Application Access Token",
  T1552: "Unsecured Credentials",
  "T1552.001": "Unsecured Credentials: Credentials In Files",
  "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
  "T1555.006": "Credentials from Password Stores: Cloud Secrets Management Stores",
  T1595: "Active Scanning",
  "T1595.002": "Active Scanning: Vulnerability Scanning",
  "T1595.003": "Active Scanning: Wordlist Scanning",
};

const TECHNIQUES = {
  path_enumeration: ["T1595.003"], sensitive_route_probe: ["T1595.003"], machine_speed_crawl: ["T1595.003"],
  host_sweep: ["T1595.003"], distributed_scan: ["T1595.003"], scanner_ua: ["T1595.003", "T1595.002"],
  unusual_method: ["T1595.002"], waf_attack: ["T1190"], waf_bypass_success: ["T1190"],
  waf_rule_family_spread: ["T1190"], payload_pattern: ["T1190"], backend_errors: ["T1190"],
  origin_bypass: ["T1190"], waf_then_success: ["T1190"], credential_stuffing: ["T1110.004"],
  failure_burst: ["T1110.004"], distributed_stuffing: ["T1110.003"], api_key_guessing: ["T1110"],
  token_abuse: ["T1550.001"], id_enumeration: ["T1119"], large_response: ["T1119"],
  request_flood: ["T1499.002"], cache_bust: ["T1499.002"], quota_exhaustion: ["T1499.003"],
  xff_mismatch: ["T1090"], sni_mismatch: ["T1090.004"], agentic_tempo: ["T1595.002", "T1595.003"],
  agent_ua: ["T1595.002", "T1595.003"], adaptive_mutation: ["T1190"], aspnet_probe: ["T1190"],
  stage_progression: ["T1190"],
};
const KEY_MISUSE = new Set(["novel_ua_family", "novel_network", "ip_churn_key"]);
const STAGE_TECHNIQUES = { foothold: ["T1059"], privilege: ["T1098.001", "T1098.003"],
  credential_access: ["T1555.006"], cloud_recon: ["T1087.004", "T1526"] };
const TECH_ID = pyre(String.raw`^(T\d{4}(?:\.\d{3})?)\b`);
const WEB_STAGES = new Set(["recon", "probe", "credential_attack", "exploit"]);
const SUCCESS_KEYS = ["sensitive_ok", "waf_through_ok", "login_ok", "upload_ok", "shell_calls"];
const CHURN = new Set(["new_client", "novel_route", "novel_host", "novel_method", "novel_ua_family",
  "novel_ja4", "rare_ua", "rare_ja4", "unusual_hour", "tls_downgrade", "scripted_client"]);
const GOOD_BOT_BLOCKERS = new Set(["waf_attack", "sensitive_route_probe", "path_enumeration",
  "id_enumeration", "large_response", "credential_stuffing", "payload_pattern", "failure_burst"]);
const LOGIN = pyre("login|signin|sign-in|logon|auth|token|session|account", "i");
const IP24 = pyre(String.raw`^(\d+\.\d+\.\d+)\.\d+$`);
const SOURCE_NAMES = {
  mde_proc: "Defender process tree on the web host (w3wp.exe, node, java, python children)",
  kv: "Key Vault audit log (secret reads)",
  aad_audit: "Entra audit log (app credentials, role assignments)",
  aad_signin: "Entra sign-in logs (failure bursts from the same IPs)",
  graph: "Microsoft Graph activity log",
};

// Reading Python-shaped values that may be Maps or plain objects.
const get = (o, k, d = undefined) => {
  if (o instanceof Map) return o.has(k) ? o.get(k) : d;
  if (o && typeof o === "object" && Object.hasOwn(o, k)) return o[k];
  return d;
};
const keys = (o) => (o instanceof Map ? [...o.keys()] : o && typeof o === "object" ? Object.keys(o) : []);
const truthy = (v) => !(v === undefined || v === null || v === false || v === 0 || v === "" ||
  (Array.isArray(v) && !v.length) || (v instanceof Map && !v.size) ||
  (typeof v === "object" && !Array.isArray(v) && !(v instanceof Map) && !Object.keys(v).length));
const isDict = (v) => v instanceof Map || (v !== null && typeof v === "object" && !Array.isArray(v));
/** str() of a value read from a report: floats as Python's repr, None as "None" */
const str = (v) => (v === undefined || v === null ? "None" : typeof v === "number"
  ? (Number.isInteger(v) ? String(v) : reprFloat(v)) : v === true ? "True" : v === false ? "False" : String(v));
/** str() of a value Python holds as a float */
const fstr = (v) => (v === undefined || v === null ? "None" : reprFloat(v));

export function technique(s) {
  const t = pyStrip(s);
  const m = TECH_ID.exec(t);
  if (!m) return t;
  const tid = m[1];
  return Object.hasOwn(MITRE, tid) ? `${tid} ${MITRE[tid]}` : t;
}

function mergeTechniques(items) {
  const out = new Map();
  for (const s of items) {
    if (!s) continue;
    const name = technique(s);
    const m = TECH_ID.exec(name);
    const k = m ? m[1] : name;
    if (!out.has(k)) out.set(k, name);
  }
  return [...out.values()].sort(cmpStr);
}

export function primaryType(a) {
  const types = a.types || [];
  for (const t of TYPE_ORDER) if (types.includes(t)) return t;
  return "OUTLIER";
}

const kindsOf = (a) => new Set((a.signals || []).map((s) => s.kind));
const sig = (a, kind) => (a.signals || []).find((s) => s.kind === kind) || null;
const hasTag = (a, kind, tag) => { const s = sig(a, kind); return !!s && (s.tags || []).includes(tag); };
const topPattern = (a) => { const m = a.matched_patterns || []; return m.length ? m[0] : null; };
function campaignDays(c) {
  const d = get(c, "days");
  if (Array.isArray(d)) return d.length;
  return Math.trunc(Number(d || 0));
}

function nonWebStage(chain) {
  const events = get(chain, "events") || [];
  if (events.some((e) => (get(e, "source") || "web") !== "web")) return true;
  return keys(get(chain, "stages") || {}).some((st) => !WEB_STAGES.has(st));
}

function goodBotOnly(a) {
  const feats = a.features || {};
  const bots = get(feats, "bots");
  if (isDict(bots) && keys(bots).length) {
    const ks = keys(bots);
    return ks.length === 1 && ks[0] === "good";
  }
  const crawl = sig(a, "machine_speed_crawl");
  if (crawl !== null) return crawl.severity === 1;
  return false;
}

// --- axes and outcome (analyst.py; DESIGN.md 13.14) -------------------------------------------

export const EXECUTION_SIGNALS = new Set(["agentic_tempo", "adaptive_mutation"]);
const HOSTILE = new Set([...GOOD_BOT_BLOCKERS, "waf_bypass_success", "waf_then_success",
  "aspnet_probe", "stage_progression", "backend_errors", "cisa_ioc", "threat_intel_ip"]);

/** "execution" or "attack" for a signal's risk factor; `kinds` are the session's signals */
export function signalAxis(kind, kinds) {
  if (EXECUTION_SIGNALS.has(kind)) return "execution";
  if (kind === "machine_speed_crawl" && ![...kinds].some((k) => HOSTILE.has(k))) return "execution";
  return "attack";
}

export const OUTCOME_LEVELS = ["attempted", "indicated", "confirmed"];
export const OUTCOME_NOTE = "inferred from status codes; a 2xx, 5xx or WAF-through response is not proof of " +
  "exploitation";
const ATTEMPT_SIGNALS = [["payload_pattern", "injection markers in requests"],
  ["sensitive_route_probe", "sensitive paths probed"],
  ["unusual_method", "unusual HTTP methods"],
  ["id_enumeration", "object ids enumerated"],
  ["waf_attack", "WAF attack-rule matches"]];
const OUTCOME_SOURCE = { mde_proc: "Defender process", kv: "Key Vault", aad_audit: "Entra audit",
  graph: "Graph", aad_signin: "Entra sign-in" };

function sigTags(a, kind) {
  const out = [];
  for (const s of a.signals || []) if (get(s, "kind") === kind) out.push(...(get(s, "tags") || []));
  return out;
}

/** The outcome of an anomaly's attack (analyst.py attack_outcome) */
export function attackOutcome(a) {
  const kinds = new Set((a.signals || []).map((s) => get(s, "kind")));
  const feats = a.features || {};
  const stages = truthy(a.stages) ? a.stages : (get(feats, "stages") || {});
  const has = (k) => keys(stages).includes(k);
  const attempted = [];
  const wm = Math.trunc(Number(get(feats, "waf_matched") || 0));
  if (wm > 0) attempted.push(`${wm} requests matched a WAF rule`);
  for (const [k, txt] of ATTEMPT_SIGNALS) if (kinds.has(k) && !(k === "waf_attack" && wm > 0)) attempted.push(txt);
  if (has("probe")) attempted.push("probe requests (blocked, matched or probing paths)");
  const indicated = [];
  if (sigTags(a, "sensitive_route_probe").includes("success")) indicated.push("a sensitive path answered 2xx (status-inferred)");
  if (sigTags(a, "waf_bypass_success").includes("ok")) {
    indicated.push("an attack-rule match reached the origin and answered 2xx (status-inferred)");
  }
  if (kinds.has("waf_then_success")) indicated.push("blocked by the WAF, then the route answered elsewhere (status-inferred)");
  if (sigTags(a, "adaptive_mutation").includes("through")) indicated.push("a mutated retry got through (status-inferred)");
  if (has("exploit") || has("post")) {
    indicated.push("exploit-stage responses: 2xx on a secret or upload route, 5xx after a " +
      "probe, or a matched request answered (status-inferred)");
  }
  const camp = a.campaign;
  const chain = isDict(camp) ? (get(camp, "kill_chain") || {}) : {};
  const conf = isDict(chain) ? get(chain, "confirmed_by") : null;
  // only for a session that made attack requests (analyst.attack_outcome)
  if (isDict(conf) && truthy(conf) && (indicated.length || attempted.length)) {
    const src = get(conf, "source") || "";
    return { level: "confirmed",
      because: [`${OUTCOME_SOURCE[src] || src} ${str(get(conf, "stage"))} joined to campaign ` +
        `${str(get(camp, "id"))} by ${str(get(conf, "join"))}: ${str(get(conf, "what"))}`, ...indicated, ...attempted],
      missing: [] };
  }
  if (indicated.length) {
    return { level: "indicated", because: [...indicated, ...attempted],
      missing: [OUTCOME_NOTE, "host telemetry (Defender, Key Vault, Entra, Graph) joined to the " +
        "campaign would confirm it"] };
  }
  if (attempted.length) return { level: "attempted", because: attempted, missing: ["no response suggests the attack succeeded"] };
  return { level: null, because: [], missing: [] };
}

function factors(a, atype, campaignMinKeys, text) {
  const signals = a.signals || [];
  const types = a.types || [];
  const f = [];
  const cx = isDict(a.cisa) ? a.cisa : null;
  const auth = !!(cx && truthy(get(cx, "authorized")));
  const skinds = signals.map((s) => s.kind);
  for (const s of signals) {
    if (s.kind !== "new_client" && !(auth && s.kind === "cisa_ioc")) f.push([s.severity, text ? s.text : "", signalAxis(s.kind, skinds)]);
  }
  const c = a.cluster;
  if (truthy(c)) {
    const n = get(c, "cluster_keys") || (get(c, "entities") || []).length;
    f.push([2, text ? `Near-identical behaviour from ${str(n)} networks (similarity ` +
      `${fstr(get(c, "min_similarity"))}-${fstr(get(c, "max_similarity"))}) suggests a coordinated campaign` : ""]);
  }
  const nn = a.nn_score;
  if (nn !== undefined && nn !== null && nn < 0.5) f.push([1, text ? `Very low similarity to any baseline session (${fstr(nn)})` : ""]);
  const top = topPattern(a);
  if (top && get(top, "family") === "attack" && get(top, "confidence") === "high") {
    f.push([1, text ? `Matches the known attack pattern '${str(get(top, "name") || get(top, "id"))}' ` +
      `(score ${fstr(get(top, "score"))}, high confidence)` : ""]);
  }
  const camp = a.campaign;
  if (isDict(camp) && keys(camp).length) {
    const days = campaignDays(camp), nets = Math.trunc(Number(get(camp, "networks") || 0));
    if (days >= 2 || nets >= campaignMinKeys) {
      f.push([1, text ? `Part of campaign ${str(get(camp, "id"))}: ${days} day(s), ${nets} network(s)` : ""]);
    }
    const success = get(camp, "success") || {};
    const hit = SUCCESS_KEYS.filter((k) => truthy(get(success, k)));
    if (hit.length) f.push([1, text ? `The campaign succeeded somewhere: ${hit.join(", ")}` : ""]);
    const chain = get(camp, "kill_chain") || {};
    if (truthy(get(chain, "full_chain")) || truthy(get(camp, "full_chain"))) {
      const inferred = truthy(get(chain, "full_chain_inferred")) || truthy(get(camp, "full_chain_inferred"));
      f.push([3, text ? "Full kill chain from web exploitation to cloud access within the window" +
        (inferred ? " (web stages status-inferred)" : "") : ""]);
    } else if (truthy(chain) && nonWebStage(chain)) {
      const stages = keys(get(chain, "stages") || {}).filter((s) => !WEB_STAGES.has(s));
      f.push([2, text ? `Post-exploitation stages joined from other sources: ${stages.join(", ")}` : ""]);
    }
  }
  const cisaCap = cx ? cisaFactors(a, cx, f, text) : false;
  let raw = 0;
  for (const x of f) raw += x[0];
  const caps = [];
  if (cisaCap) caps.push([6, CISA_CAP_NOTE]);
  const kinds = new Set(signals.map((s) => s.kind));
  if (!types.includes("CLUSTER") && signals.length && [...kinds].every((k) => CHURN.has(k))) {
    caps.push([6, "Only new routes, hosts or clients for this entity: everyday churn (a new " +
      "partner, an app release), capped at suspicious"]);
  }
  if (goodBotOnly(a) && ![...kinds].some((k) => GOOD_BOT_BLOCKERS.has(k))) {
    caps.push([3, "A verified good bot with no attack, sensitive-path or enumeration signal"]);
  }
  if (truthy(a.suppressed)) caps.push([2, `Suppressed: ${a.suppressed}`]);
  if (top && get(top, "family") === "benign" && get(top, "confidence") === "high" &&
      !signals.some((s) => s.severity >= 3)) {
    caps.push([4, `Matches the benign pattern '${str(get(top, "name") || get(top, "id"))}' with high ` +
      "confidence and has no strong signal"]);
  }
  if (caps.length) {
    caps.sort((x, y) => (x[0] - y[0]) || cmpStr(x[1], y[1]));
    const [cap, why] = caps[0];
    if (raw > cap) f.push([cap - raw, text ? why : ""]);
  }
  return f;
}

export const CISA_CAP_NOTE = "CISA: IP-only or low-confidence match without behavioural corroboration; " +
  "historical VPS and Bitrise correlation addresses must not be blocked on a single match";

/** Corroboration of a CISA indicator match (DESIGN.md 26.5): a non-churn signal other than
 * cisa_ioc with severity >= 2, a matched attack-family pattern other than cisa_artex_ioc,
 * kill-chain stages beyond the web, or >= 2 distinct CISA categories */
export function cisaCorroborated(a) {
  for (const s of a.signals || []) if (s.kind !== "cisa_ioc" && !CHURN.has(s.kind) && s.severity >= 2) return true;
  for (const m of a.matched_patterns || []) if (get(m, "family") === "attack" && get(m, "id") !== "cisa_artex_ioc") return true;
  const camp = a.campaign;
  const chain = isDict(camp) ? (get(camp, "kill_chain") || {}) : {};
  if (truthy(chain) && nonWebStage(chain)) return true;
  const cx = a.cisa || {};
  return keys(get(cx, "categories") || {}).length >= 2;
}

/** The CISA verdict factors appended to f; true when the cap of 6 applies */
function cisaFactors(a, cx, f, text) {
  if (truthy(get(cx, "authorized"))) {
    f.push([0, text ? "Authorized ARTEX testing (cisa_authorized)" : ""]);
    return false;
  }
  const st = get(cx, "strength") || "";
  const cats = keys(get(cx, "categories") || {}).sort(cmpStr).join(", ");
  const corr = cisaCorroborated(a);
  const note = claimOnly(get(cx, "categories") || {}) ? CLAIM_NOTE : "";
  if (st === "strong") {
    f.push([4, text ? `CISA ARTEX indicator: ${cats} (rule 261455, level high)${note}` : ""]);
    return false;
  }
  if (st === "medium") {
    f.push([corr ? 2 : 1, text ? `CISA ARTEX indicator: ${cats} (rule 261455, medium confidence)${note}` : ""]);
    return !corr;
  }
  if (get(cx, "ip") === "attributed") {
    f.push([2, text ? "Client address on the CISA ARTEX list" : ""]);
    return !corr;
  }
  f.push([0, text ? "CISA ARTEX match on a shared-egress, claimed or generic indicator only" : ""]);
  return !corr;
}

const clamp = (n) => Math.max(0, Math.min(10, n));
export const verdictOf = (score) => (score >= 7 ? "likely_malicious" : score >= 3 ? "suspicious" : "benign");
const verdict = (score) => (score >= 7 ? "likely_malicious" : score >= 3 ? "suspicious" : "benign");

/** The heuristic risk score only (no text) */
export function heuristicRisk(a, atype = null, campaignMinKeys = DEFAULT_CAMPAIGN_MIN_KEYS) {
  let s = 0;
  for (const x of factors(a, atype || primaryType(a), campaignMinKeys, false)) s += x[0];
  return clamp(s);
}

export function heuristicAnalysis(a, atype, campaignMinKeys = DEFAULT_CAMPAIGN_MIN_KEYS) {
  const fs = factors(a, atype, campaignMinKeys, true).map((x) => ({ score_modifier: x[0], explanation: x[1],
    axis: x.length > 2 ? x[2] : "attack" }));
  let s = 0;
  for (const x of fs) s += x.score_modifier;
  const score = clamp(s);
  const kinds = kindsOf(a);
  const who = a.display || a.entity || "";
  const parts = (a.signals || []).slice(0, 3).map((x) => x.text);
  const top = topPattern(a);
  if (top) parts.push(`matches ${str(get(top, "name") || get(top, "id"))} (${str(get(top, "confidence"))})`);
  const camp = a.campaign;
  if (isDict(camp) && truthy(get(camp, "id"))) parts.push(`campaign ${str(get(camp, "id"))}`);
  return {
    summary: `${atype} session for ${who}: ` + (parts.join("; ") || "no strong key signals"),
    verdict: verdict(score),
    risk_factors: fs,
    risk_score: score,
    attack_techniques: techniques(kinds, a),
    catalogue: catalogue(a),
    recommended_actions: actions(kinds, a),
  };
}

function uploads(a) {
  if (kindsOf(a).has("large_upload")) return true;
  const feats = a.features || {};
  if (truthy(get(feats, "uploads"))) return true;
  const motifs = [...(get(feats, "motifs") || []), ...(a.motifs || []).filter(isDict).map((m) => get(m, "motif", ""))];
  return motifs.some((m) => str(m).includes("U"));
}

const CISA_WEB_CATS = new Set(["ua", "header", "query", "token", "tool"]);

function techniques(kinds, a) {
  let out = [];
  for (const k of kinds) out.push(...(TECHNIQUES[k] || []));
  if ((a.kind === "key" || a.kind === "user") && [...kinds].some((k) => KEY_MISUSE.has(k))) out.push("T1078", "T1552");
  if (kinds.has("periodic_beacon") && kinds.has("rare_route")) out.push("T1505.003", "T1071.001");
  if (hasTag(a, "bot_manager", "bad")) out.push("T1595");
  if (hasTag(a, "sensitive_route_probe", "success")) out.push("T1552.001");
  if (["adaptive_mutation", "aspnet_probe", "stage_progression"].some((k) => kinds.has(k)) && uploads(a)) out.push("T1505.003");
  if (kinds.has("request_flood") && ((a.types || []).includes("CLUSTER") || truthy(a.cluster))) out.push("T1498");
  const cx = a.cisa;
  if (kinds.has("cisa_ioc") && isDict(cx) && !truthy(get(cx, "authorized"))) {
    const cats = new Set(keys(get(cx, "categories") || {}));
    if ([...cats].some((c) => CISA_WEB_CATS.has(c)) || (get(cx, "ip") === "attributed" && a.kind === "ip")) out.push("T1595.002");
    if (cats.has("account") && (a.kind === "user" || a.kind === "key")) out.push("T1110", "T1078");
  }
  for (const m of a.matched_patterns || []) out.push(...(get(m, "mitre") || []));
  const camp = a.campaign;
  const chain = isDict(camp) ? (get(camp, "kill_chain") || {}) : {};
  for (const st of keys(get(chain, "stages") || {})) out.push(...(STAGE_TECHNIQUES[st] || []));
  if ((get(chain, "events") || []).some((e) => (str(get(e, "what", "")) + str(get(e, "detail", ""))).includes("imds"))) out.push("T1552.005");
  out.push(...(get(chain, "mitre") || []));
  return mergeTechniques(out);
}

function catalogue(a) {
  const ids = new Set();
  for (const s of a.signals || []) for (const i of (s.catalogue && s.catalogue.length ? s.catalogue : signalIds(s.kind, s.refs || []))) ids.add(i);
  for (const m of a.matched_patterns || []) for (const i of get(m, "catalogue") || []) ids.add(i);
  const camp = a.campaign;
  if (isDict(camp)) for (const st of keys(get(get(camp, "kill_chain") || {}, "stages") || {})) for (const i of STAGE_IDS[st] || []) ids.add(i);
  return [...ids].sort(cmpStr);
}

function hosts(a, n = 3) {
  const counts = new Map();
  for (const e of a.edges || []) {
    const h = get(e, "host");
    if (h !== undefined) counts.set(h, (counts.get(h) || 0) + Math.trunc(Number(get(e, "requests") || 0)));
  }
  return [...counts].sort((x, y) => (y[1] - x[1]) || cmpStr(x[0], y[0])).slice(0, n).map(([h]) => h);
}

function routes(a, pred, n = 3) {
  const out = [];
  for (const e of a.edges || []) {
    const r0 = get(e, "route");
    if (r0 !== undefined && pred(e)) {
      const r = pyStrip(`${get(e, "method", "")} ${r0}`);
      if (!out.includes(r)) out.push(r);
    }
    if (out.length >= n) break;
  }
  return out;
}

function target(a) {
  const kind = a.kind, disp = a.display || a.entity || "";
  if (kind === "ip") {
    const m = IP24.exec(disp);
    return m ? `the client ${disp} (or ${m[1]}.0/24)` : `the client ${disp}`;
  }
  if (kind === "net") return `the network ${disp}`;
  return `the sources used by ${disp}`;
}

const join = (xs) => (xs.length ? xs.join(", ") : "the affected hosts");

function actions(kinds, a) {
  const who = a.display || a.entity || "";
  const kind = a.kind;
  const hs = hosts(a);
  const tgt = target(a);
  const acts = [];
  const any = (...ks) => ks.some((k) => kinds.has(k));
  const eg = (e, k) => get(e, k);
  if (truthy(a.suppressed)) {
    acts.push(`Suppressed (${a.suppressed}): confirm the scan of ${who} is sanctioned and ` +
      "scheduled; if not, treat it as below");
  }
  if (any("scanner_ua", "path_enumeration", "sensitive_route_probe", "machine_speed_crawl", "host_sweep", "distributed_scan")) {
    acts.push(`Add a Front Door WAF custom rule blocking ${tgt} (match on SocketAddr), or a ` +
      `rate-limit rule on ${join(hs)}; use a geo-match rule if the sources cluster ` +
      "in countries you do not serve");
    if (hasTag(a, "sensitive_route_probe", "success")) {
      let ok = routes(a, (e) => truthy(eg(e, "ok")) && (get(e, "s4xx", 0) === 0));
      if (!ok.length) ok = ["the exposed files"];
      acts.push(`A sensitive file was served (${ok.join(", ")}): remove it from the site and ` +
        "rotate every secret it held (.env values, web.config connection strings and " +
        "machineKey, credentials in .git history); assume they were read");
    }
  }
  if (hasTag(a, "waf_attack", "detection") || kinds.has("waf_bypass_success")) {
    acts.push("Switch the Front Door WAF policy from Detection to Prevention mode, review the " +
      "managed-rule exclusions and overrides that let these requests through, and check " +
      "the origin's logs (App Service HTTP logs, Application Insights) for the requests " +
      "that got through: " + join(routes(a, (e) => truthy(eg(e, "waf_through")))));
  }
  if (kinds.has("backend_errors")) {
    const failing = routes(a, (e) => truthy(eg(e, "s5xx")));
    acts.push("Treat the origin errors as possible exploitation: inspect the origin (App Service " +
      "logs, Application Insights exceptions, Kudu process list) for " +
      (failing.length ? failing.join(", ") : "the failing routes"));
  }
  if (any("credential_stuffing", "distributed_stuffing", "failure_burst")) {
    let login = routes(a, (e) => LOGIN.test(get(e, "route", "")));
    if (!login.length) login = ["the login route"];
    acts.push(`Add a Front Door WAF rate-limit custom rule on ${login.join(", ")}, a JavaScript ` +
      "challenge or CAPTCHA on it, and the Bot Manager rule set; force a password reset " +
      "for any account that signed in successfully from these sources");
    if (kinds.has("distributed_stuffing")) {
      acts.push("This is one network of a stuffing run spread over many networks: blocking " +
        "networks will not help. Rate-limit and challenge the login route itself, and " +
        "check which accounts were tried (with the Entra sign-in source, by IP)");
    }
  }
  if ((kind === "key" || kind === "user") && [...kinds].some((k) => KEY_MISUSE.has(k))) {
    acts.push(`Treat the API key ${who} as leaked: regenerate the API Management subscription ` +
      "key (primary and secondary), tell the owner, and add rate-limit-by-key and an " +
      "ip-filter policy for the partner's known addresses");
  }
  if (kinds.has("api_key_guessing")) {
    acts.push(`Block ${tgt} with an API Management ip-filter policy or a WAF rule, and check ` +
      "that subscription keys are long random values (not guessable or reused)");
  }
  if (kinds.has("token_abuse")) {
    acts.push("Check the validate-jwt policy (audience, issuer, expiry) and revoke the refresh " +
      "tokens of the identity the tokens belong to");
  }
  if (kinds.has("quota_exhaustion")) {
    acts.push("Tighten quota-by-key and rate-limit-by-key for this product, and ask the key " +
      "owner whether the volume is expected");
  }
  if (kinds.has("id_enumeration")) {
    let en = routes(a, (e) => (get(e, "distinct_ids") || 0) > 1);
    if (!en.length) en = ["the enumerated route"];
    acts.push(`Fix the object-level authorization check on ${en.join(", ")} (each id must ` +
      "belong to the caller), add per-key rate limits, and review what the 2xx " +
      "responses returned");
  }
  if (kinds.has("periodic_beacon") && kinds.has("rare_route")) {
    acts.push(`Possible web shell on ${join(hs)}: isolate the App Service (access ` +
      "restrictions deny all, or stop it), remove the file, redeploy from a known-good " +
      "build, and rotate the site's credentials, publish profile and managed-identity " +
      "access");
  }
  if (kinds.has("origin_bypass")) {
    acts.push("Restrict the origin with App Service access restrictions that allow only the " +
      "AzureFrontDoor.Backend service tag AND check the X-Azure-FDID header for your " +
      "Front Door profile id (the service tag alone admits other customers' Front Doors)");
  }
  if (any("request_flood", "cache_bust")) {
    acts.push(`Add a Front Door rate-limit rule for ${tgt} on ${join(hs)}, and set caching ` +
      "rules to ignore unknown query strings (or cache only the expected parameters)");
  }
  if (kinds.has("xff_mismatch")) {
    acts.push("Attribute requests by the socket IP: do not trust X-Forwarded-For at the origin " +
      "for allow-lists, rate limits or audit");
  }
  if (kinds.has("sni_mismatch")) {
    acts.push("Requests whose SNI and Host differ: check for domain fronting and make sure every " +
      "custom domain's route rejects hosts it does not serve");
  }
  if (kinds.has("unusual_method")) {
    acts.push("Add a WAF custom rule allowing only the methods the site uses (block TRACE, " +
      "TRACK, PROPFIND, DEBUG)");
  }
  if (kinds.has("tls_downgrade")) acts.push("Set the minimum TLS version to 1.2 on the Front Door custom domains");
  if (hasTag(a, "bot_manager", "bad")) acts.push("Set the Bot Manager rule set's BadBots action to Block");
  if (kinds.has("aspnet_probe") || (a.matched_patterns || []).some((m) => get(m, "id") === "aspnet_iis_exploitation")) {
    acts.push("ASP.NET / IIS: block trace.axd, elmah.axd and internal folders (bin, App_Data, " +
      "web.config) at the WAF, remove debug handlers, patch the .NET Framework and IIS, " +
      "rotate the machineKey (ViewState deserialization depends on it) and make sure " +
      "ViewState MAC validation is on; treat a 500 after ViewState POSTs, or an .aspx " +
      "upload, as possible compromise");
  }
  const cx = a.cisa;
  if (isDict(cx) && kinds.has("cisa_ioc") && !truthy(get(cx, "authorized"))) {
    const ip = a.display || a.entity || "";
    if (get(cx, "strength") === "strong") {
      acts.push(`Block ${ip} (WAF custom rule), hunt the indicators across other sources, ` +
        "confirm no authorized ARTEX test is running (CISA FP guidance)");
    } else {
      acts.push("Do not block on this match alone (CISA: Bitrise / historical VPS addresses " +
        `need corroboration). Watch ${ip} and correlate`);
    }
    if (get(cx, "ip") === "shared") {
      acts.push("The address is shared egress (e.g. Cloudflare WARP); blocking it blocks " +
        "unrelated users");
    }
  }
  const camp = isDict(a.campaign) ? a.campaign : {};
  // From the execution classification (DESIGN.md 13.14 G.1): adaptive automation or an AI tier,
  // the campaign's machine-speed chain, or (reports without a classification) the deprecated
  // campaign flag; a user agent alone (agent_ua) is a client claim and never does.
  const cls = isDict(a.classification) ? a.classification : null;
  const ex = cls && isDict(get(cls, "execution")) ? get(cls, "execution") : null;
  const chain0 = isDict(get(camp, "kill_chain")) ? get(camp, "kill_chain") : {};
  let agentic, aiState = "unconfirmed";
  if (ex !== null) {
    agentic = ["adaptive", "ai_suspected", "ai_confirmed"].includes(get(ex, "primary")) || truthy(get(chain0, "machine_speed"));
    aiState = get(ex, "ai") || "unconfirmed";
  } else {
    agentic = any("agentic_tempo", "adaptive_mutation", "stage_progression") ||
      truthy(get(camp, "agentic")) || (a.matched_patterns || []).some((m) => get(m, "id") === "agentic_attack");
  }
  if (agentic) {
    acts.push(`Adaptive automated attack (AI involvement ${aiState}): fast operations can go ` +
      "from first request to cloud control in under three hours, so act on the whole " +
      "campaign at once: block its " +
      `IPs and networks (${tgt}) with a WAF custom rule and rate limit, and isolate the ` +
      `origin host (${join(hs)})`);
    const chain = get(camp, "kill_chain") || {};
    const hasChain = truthy(chain);
    const stages = new Set(keys(get(chain, "stages") || {}));
    if (stages.has("foothold") || stages.has("credential_access") || !hasChain) {
      acts.push("Rotate the site's managed-identity access (restart the app or reassign the " +
        "identity) and rotate every Key Vault secret read in the window");
    }
    if (stages.has("privilege") || !hasChain) {
      acts.push("Remove app credentials added in the window, revoke new role assignments, and " +
        "revoke the refresh tokens of the identities involved");
    }
    let missing = get(chain, "missing_sources");
    if (!truthy(missing)) missing = hasChain ? [] : ["mde_proc", "kv", "aad_audit", "graph"];
    if (missing.length) {
      acts.push("Check by hand what these missing sources would show: " +
        missing.map((m) => SOURCE_NAMES[m] ?? m).join(", "));
    }
  }
  if (truthy(get(camp, "id"))) {
    let first = get(camp, "first_day");
    if (!truthy(first)) first = (get(camp, "days_seen") || [null])[0];
    const nets = get(camp, "sample_networks") || [];
    const sg = get(camp, "signature") || {};
    let line = `Campaign ${str(get(camp, "id"))}`;
    if (truthy(first)) line += ` first seen ${str(first)}`;
    line += `, ${campaignDays(camp)} day(s), ${str(get(camp, "networks", 0))} network(s)`;
    if (nets.length) line += ` (${nets.slice(0, 5).join(", ")})`;
    if (truthy(get(camp, "hosts"))) line += `, hosts ${keys(get(camp, "hosts")).sort(cmpStr).slice(0, 5).join(", ")}`;
    line += ": where networks rotate, block by signature";
    const nonEmpty = (v, extra = []) => v !== undefined && v !== null && v !== "" && v !== "-" && !extra.includes(v);
    const bits = [nonEmpty(get(sg, "U"), ["browser"]) ? `UA ${str(get(sg, "U"))}` : "",
      nonEmpty(get(sg, "J")) ? `JA4 ${str(get(sg, "J"))}` : "",
      nonEmpty(get(sg, "M")) ? `route sequence ${str(get(sg, "M"))}` : ""].filter((b) => b);
    acts.push(line + (bits.length ? ` (${bits.join(", ")})` : " (user agent, JA4, route sequence)"));
  }
  if (kinds.has("threat_intel_ip")) acts.push("Block the listed IPs at the WAF and review everything else they requested");
  if ((a.types || []).includes("CLUSTER")) {
    acts.push("Pivot on the shared routes, user agents and TLS fingerprints across the clustered " +
      "clients to scope the campaign");
  }
  if (!acts.length) {
    acts.push(`Ask the owner of ${who} whether these hosts, routes and clients are expected; ` +
      "review the session's requests in the Front Door and App Service logs");
  }
  return acts;
}

function campaignContext(a, campaigns) {
  const camp = a.campaign;
  if (!isDict(camp) || !truthy(get(camp, "id"))) return a;
  const full = campaigns.get(get(camp, "id"));
  if (!full) return a;
  const ctx = camp instanceof Map ? Object.fromEntries(camp) : { ...camp };
  for (const k of ["patterns", "success", "signature", "hosts", "agentic", "kill_chain"]) {
    if (get(full, k) !== undefined && !(k in ctx)) ctx[k] = get(full, k);
  }
  const days = get(full, "days");
  if (Array.isArray(days)) {
    ctx.days_seen = days.slice(0, 30);
    ctx.first_day = days.length ? days[0] : null;
  }
  if (truthy(get(full, "sample_networks"))) ctx.sample_networks = [...get(full, "sample_networks")].slice(0, 10);
  return { ...a, campaign: ctx };
}

/** Fill `analysis` on every anomaly (heuristic) and sort them by (-risk_score, start, entity) */
export function analyseAll(report, { campaignMinKeys = DEFAULT_CAMPAIGN_MIN_KEYS } = {}) {
  const anomalies = report.anomalies || [];
  const campaigns = new Map();
  for (const c of report.campaigns || []) if (isDict(c)) campaigns.set(get(c, "id"), c);
  for (const a of anomalies) {
    const ctx = campaignContext(a, campaigns);
    a.analysis = { backend: "heuristic", ...heuristicAnalysis(ctx, primaryType(a), campaignMinKeys) };
  }
  adjustRollups(report, finishClassification(report, anomalies));
  anomalies.sort((x, y) => (y.analysis.risk_score - x.analysis.risk_score) ||
    ((x.start ?? 0) - (y.start ?? 0)) || cmpStr(x.entity ?? "", y.entity ?? ""));
  if (report.ips) finishIps(report);     // the verdict fields of report.ips (splunk/DESIGN.md 23.2)
  return report;
}
