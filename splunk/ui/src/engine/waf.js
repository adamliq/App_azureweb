// waf.py: Front Door WAF rows -> hits, and the per-request verdict (one answer per request
// from its matched-rule rows). Records are plain objects with the Python NamedTuple's fields,
// in the same order.

import { PAYLOAD_EXEMPLAR, payloadKinds, redactQuery, redactUrl, memo } from "./route.js";
import { pyre, pyFull } from "./pyre.js";
import { pyStrip, lower, upper, cpSlice, cpLen, cmpStr } from "./pystr.js";
import { pyStr } from "./pyjson.js";

export const MAX_MATCH_VARS = 8, MAX_MATCH_VALUE = 64;

export const WAF_HIT_FIELDS = ["id", "ts", "tracking_ref", "resource", "policy", "mode", "rule",
  "ruleset", "version", "group", "rule_id", "action", "host", "path", "query_keys", "client_ip",
  "socket_ip", "match_vars", "match_values", "resource_id", "ioc", "pshape", "penc", "src", "qpol",
  "pstat", "marks"];
export const VERDICT_FIELDS = ["rules", "groups", "actions", "final_action", "mode", "blocked",
  "matched", "bot", "challenge", "custom", "match_vars"];

/** A WafHit from its fields in Python's positional order. */
export function wafHit(...v) {
  // one literal in WAF_HIT_FIELDS order (fast properties; see webRequest in parser.js)
  return { kind: "waf", id: v[0], ts: v[1], tracking_ref: v[2], resource: v[3], policy: v[4], mode: v[5],
    rule: v[6], ruleset: v[7], version: v[8], group: v[9], rule_id: v[10], action: v[11], host: v[12],
    path: v[13], query_keys: v[14], client_ip: v[15], socket_ip: v[16], match_vars: v[17],
    match_values: v[18], resource_id: v.length > 19 ? v[19] : "", ioc: v.length > 20 ? v[20] : "",
    pshape: v.length > 21 ? v[21] : 0, penc: v.length > 22 ? v[22] : 0,
    // 0.1.7: the source category ("waf" Front Door | "agwf" Application Gateway), repeated
    // parameter names / payload numbers and marks of the requestUri
    src: v.length > 23 ? v[23] : "waf", qpol: v.length > 24 ? v[24] : 0,
    pstat: v.length > 25 ? v[25] : 0, marks: v.length > 26 ? v[26] : "" };
}

export const ACTION_PRECEDENCE = ["block", "jschallengeblock", "redirect", "jschallengeissued",
  "jschallenge", "anomalyscoring", "log", "jschallengepass", "allow"];
const ACTION_RANK = new Map(ACTION_PRECEDENCE.map((a, i) => [a, i]));
export const BENIGN_ACTIONS = new Set(["allow", "jschallengepass", "jschallengevalid"]);
export const DRS_GROUPS = new Set(["SQLI", "XSS", "LFI", "RFI", "RCE", "PHP", "NODEJS", "JAVA",
  "PROTOCOL-ENFORCEMENT", "PROTOCOL-ATTACK", "SCANNER-DETECTION", "METHOD-ENFORCEMENT",
  "SESSION-FIXATION", "GENERAL", "MS-ThreatIntel-WebShells", "MS-ThreatIntel-AppSec",
  "MS-ThreatIntel-SQLI", "MS-ThreatIntel-CVEs", "BLOCKING"]);
export const ATTACK_GROUPS = new Set([...DRS_GROUPS].filter((g) => g !== "BLOCKING" && g !== "METHOD-ENFORCEMENT"));
const DRS_UPPER = new Map([...DRS_GROUPS].map((g) => [upper(g), g]));
const BOT_CLASS = { BadBots: "bad", UnknownBots: "unknown", GoodBots: "good" };
const BOT_RANK = { "": 0, good: 1, unknown: 2, bad: 3 };
const VERSION = pyFull(String.raw`\d+(\.\d+)*`);

/** 'Microsoft_DefaultRuleSet-2.1-SQLI-942100' -> ['DRS', '2.1', 'SQLI', '942100'] */
export const parseRuleName = memo((raw) => {
  const name = pyStrip(raw || "");
  const parts = name.split("-");
  if (parts.length >= 4) {
    const head = lower(parts[0]);
    const ruleset = head.endsWith("defaultruleset") ? "DRS" : head.endsWith("botmanagerruleset") ? "BotManager" : "";
    if (ruleset) {
      for (let vi = 1; vi < parts.length - 2; vi++) {
        if (VERSION.test(parts[vi])) {
          let group = parts.slice(vi + 1, -1).join("-");
          if (group) {
            if (ruleset === "DRS" && DRS_GROUPS.has(upper(group)) && !DRS_GROUPS.has(group)) group = upper(group);
            return [ruleset, parts[vi], group, parts[parts.length - 1]];
          }
          break;
        }
      }
    }
  }
  return ["Custom", "", "custom", name];
}, 4096);

// Application Gateway firewall rows (design 0.1.7 section 3.3): the group of a CRS / DRS rule id
// comes from its first three digits
export const AGW_GROUPS = { 911: "METHOD-ENFORCEMENT", 913: "SCANNER-DETECTION",
  920: "PROTOCOL-ENFORCEMENT", 921: "PROTOCOL-ATTACK", 930: "LFI", 931: "RFI", 932: "RCE",
  933: "PHP", 934: "NODEJS", 941: "XSS", 942: "SQLI", 943: "SESSION-FIXATION", 944: "JAVA",
  949: "BLOCKING", 980: "BLOCKING" };
export const AGW_MS_GROUPS = { 99001: "MS-ThreatIntel-CVEs", 99005: "MS-ThreatIntel-WebShells",
  99030: "MS-ThreatIntel-AppSec", 99031: "MS-ThreatIntel-SQLI" };
export const AGW_GENERAL = ["200002", "200003", "200004"];
export const AGW_BOT_GROUPS = { 1: "BadBots", 2: "GoodBots", 3: "UnknownBots" };
export const AGW_ACTIONS = { matched: ["anomalyscoring", ""], detected: ["block", "detection"],
  blocked: ["block", "prevention"], allowed: ["allow", ""] };
const own = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);

/** waf.agw_ruleset */
export const agwRuleset = memo((rs) => {
  const k = lower(pyStrip(rs || "")).replaceAll(" ", "");
  if (k.endsWith("defaultruleset")) return "DRS";
  if (k.startsWith("owasp")) return "CRS";
  if (k.endsWith("botmanagerruleset")) return "BotManager";
  return "Custom";
}, 4096);

const AGW_RULE = new Map();
/** waf.agw_rule: [ruleset, version, group, rule_id, raw rule, known] */
export function agwRule(rulesetType, version, ruleId, ruleGroup) {
  const key = [rulesetType, version, ruleId, ruleGroup].join("\u0000");
  let v = AGW_RULE.get(key);
  if (v === undefined) {
    v = agwRule0(rulesetType, version, ruleId, ruleGroup);
    if (AGW_RULE.size >= 4096) AGW_RULE.clear();
    AGW_RULE.set(key, v);
  }
  return v;
}

function agwRule0(rulesetType, version, ruleId, ruleGroup) {
  const rs = agwRuleset(rulesetType);
  const rid = pyStrip(ruleId || "");
  const ver = pyStrip(version || "");
  if (rs === "Custom") {
    const name = rid || pyStrip(ruleGroup || "");
    return ["Custom", "", "custom", name, name, true];
  }
  let grp = pyStrip(ruleGroup || "");
  let known = true;
  if (grp) {
    let g = upper(grp).replaceAll("_", "-");
    if (g.startsWith("REQUEST-") && countDash(g) >= 2) {
      g = g.split("-").slice(2).join("-");
      g = g.replaceAll("APPLICATION-ATTACK-", "");
    }
    const gl = lower(grp);
    if (DRS_UPPER.has(g)) grp = DRS_UPPER.get(g);
    else if (gl === "badbots" || gl === "goodbots" || gl === "unknownbots") {
      grp = { badbots: "BadBots", goodbots: "GoodBots", unknownbots: "UnknownBots" }[gl];
    } else grp = "";
  }
  if (!grp) {
    if (rs === "BotManager") {
      const digits = lower(rid).startsWith("bot") ? rid.slice(3) : rid;
      grp = own(AGW_BOT_GROUPS, digits.slice(0, 1)) || "";
      if (!grp) { grp = "UnknownBots"; known = false; }
    } else if (cpLen(rid) === 8 && own(AGW_MS_GROUPS, rid.slice(0, 5)) !== undefined) {
      grp = AGW_MS_GROUPS[rid.slice(0, 5)];
    } else if (AGW_GENERAL.includes(rid)) {
      grp = "GENERAL";
    } else if (cpLen(rid) === 6 && own(AGW_GROUPS, rid.slice(0, 3)) !== undefined) {
      grp = AGW_GROUPS[rid.slice(0, 3)];
    } else { grp = "GENERAL"; known = false; }
  }
  return [rs, ver, grp, rid, `${rs}-${ver}-${grp}-${rid}`, known];
}
const countDash = (g) => g.split("-").length - 1;

/** waf.agw_action: [normalised action, implied mode] */
export const agwAction = memo((a) => {
  const k = lower(pyStrip(a || "")).replaceAll(" ", "").replaceAll("_", "");
  const hit = own(AGW_ACTIONS, k);
  if (hit !== undefined) return hit;
  return [normaliseAction(a), ""];
}, 4096);

/** Lower-case, spaces and underscores removed; 'logandscore' -> 'anomalyscoring'. */
export const normaliseAction = memo((a) => {
  let s = lower(pyStrip(a || "")).replaceAll(" ", "").replaceAll("_", "");
  if (s === "logandscore") s = "anomalyscoring";
  return s;
}, 4096);

export const botClass = (group) => (Object.hasOwn(BOT_CLASS, group) ? BOT_CLASS[group] : "");

export function normaliseMode(mode) {
  const m = lower(pyStrip(mode || ""));
  return m === "prevention" || m === "detection" ? m : "";
}

const SECRET_VAR = pyre(String.raw`(?i)(pass|pwd|secret|token|key|auth|session|cookie|sig|credential|otp|` +
  String.raw`pin|code|state|nonce|email|mail|user(?!-?agent)|login|phone|ssn|card)`);
const MASKED_VARS = new Set(["cookievalue", "requestcookienames", "requestbody", "initialbodycontents"]);
const URI_VARS = new Set(["requesturi", "requestline", "requestfilename", "requestbasename"]);
const QUERY_VARS = new Set(["querystring", "requestquery", "args", "argscombinedsize"]);
const CONTROL = /[\x00-\x1f\x7f-\x9f]/;
const CONTROL_G = /[\x00-\x1f\x7f-\x9f]/g;
// Python [^\W\d_]: a \w character that is not a decimal digit or "_"
const ALNUM_G = /[\p{L}\p{Nl}\p{No}]/gu;
const DIGIT_G = /\p{Nd}/gu;
const shape = (v) => v.replace(ALNUM_G, "a").replace(DIGIT_G, "9");

/** What may be stored of a WAF matchVariableValue (section 5.2). */
export function redactMatchValue(varName, value) {
  if (value === null || value === undefined) return "";
  const v = typeof value === "string" ? value : pyStr(value);
  if (!v) return "";
  const vn = typeof varName === "string" ? varName : pyStr(varName || "");
  if (v.length <= 512) return redactCached(vn, v);
  return redactMv(vn, v);
}

const RCACHE = new Map();
function redactCached(vn, v) {
  const k = vn + "\u0000" + v;
  let r = RCACHE.get(k);
  if (r === undefined) {
    r = redactMv(vn, v);
    if (RCACHE.size >= 4096) RCACHE.clear();
    RCACHE.set(k, r);
  }
  return r;
}

function redactMv(vn, v) {
  const i = vn.indexOf(":");
  const base = lower(pyStrip(i < 0 ? vn : vn.slice(0, i)));
  if (MASKED_VARS.has(base) || SECRET_VAR.test(vn)) return "***";
  if (CONTROL.test(v)) v = v.replace(CONTROL_G, "");
  if (URI_VARS.has(base) || base.endsWith("uri") || base.endsWith("url")) return cpSlice(redactUrl(v), 0, MAX_MATCH_VALUE);
  if (QUERY_VARS.has(base) || base.endsWith("querystring")) return cpSlice(redactQuery(v), 0, MAX_MATCH_VALUE);
  const kinds = payloadKinds("", v);
  if (kinds.size) return cpSlice([...kinds].sort(cmpStr).map((k) => PAYLOAD_EXEMPLAR[k]).join(""), 0, MAX_MATCH_VALUE);
  return shape(cpSlice(v, 0, MAX_MATCH_VALUE));
}

const PASSIVE_ACTIONS = new Set([...BENIGN_ACTIONS, "log", "anomalyscoring", ""]);

/** A WAF row that says 'attack' (see waf._attack_row). */
export function attackRow(ruleset, group, action) {
  if (BENIGN_ACTIONS.has(action)) return false;
  if (ruleset === "DRS" || ruleset === "CRS" || group === "BadBots") return true;
  if (group === "GoodBots") return false;
  return !PASSIVE_ACTIONS.has(action);
}

const sortedSet = (s) => [...s].sort(cmpStr);

/** Fold the WAF rows of one trackingReference into one verdict. */
export function verdict(hits) {
  const rules = new Set(), groups = new Set(), actions = new Set(), custom = new Set(), mvars = new Set();
  let mode = "", bot = "", matched = false, hasBlock = false;
  let blockModes = 0;          // 1: a block row with mode "", 2: prevention, 4: detection
  let cBlock = false, cPass = false, cIssued = false;
  for (const h of hits) {
    rules.add(h.rule_id);
    groups.add(h.group);
    const a = h.action;
    actions.add(a);
    if (h.ruleset === "Custom") custom.add(h.rule_id);
    if (h.mode === "prevention" || (h.mode === "detection" && !mode)) mode = h.mode;
    const b = botClass(h.group);
    if (BOT_RANK[b] > BOT_RANK[bot]) bot = b;
    if (!matched && attackRow(h.ruleset, h.group, a)) matched = true;
    if (a === "block") {
      hasBlock = true;
      blockModes |= h.mode === "prevention" ? 2 : h.mode === "detection" ? 4 : 1;
    }
    else if (a === "jschallengeblock") cBlock = true;
    else if (a === "jschallengepass" || a === "jschallengevalid") cPass = true;
    else if (a === "jschallengeissued" || a === "jschallenge") cIssued = true;
    for (const m of h.match_vars) mvars.add(m);
  }
  let final = "";
  if (actions.size) {
    const n = ACTION_RANK.size;
    let best = null;
    for (const a of actions) {
      const r = ACTION_RANK.has(a) ? ACTION_RANK.get(a) : n;
      if (best === null || r < best[0] || (r === best[0] && cmpStr(a, best[1]) < 0)) best = [r, a];
    }
    final = best[1];
  }
  const ch = cBlock ? "block" : cPass ? "pass" : cIssued ? "issued" : "";
  return {
    rules: sortedSet(rules), groups: sortedSet(groups), actions: sortedSet(actions),
    final_action: final, mode,
    blocked: !!(blockModes & 2 || (blockModes & 1 && mode === "prevention")), matched, bot,
    challenge: ch, custom: sortedSet(custom), match_vars: sortedSet(mvars).slice(0, MAX_MATCH_VARS),
  };
}
