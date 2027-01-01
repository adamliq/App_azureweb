// extras.py: the optional extra sources of the kill chain (DESIGN.md section 13.9). Records of
// Defender process events, Key Vault audit, Entra audit and sign-ins and Graph activity are
// parsed into compact ExtraEvents, reduced per key into episodes, and only qualifying episodes
// reach the parent. An ExtraEvent is { kind: "x", <EXTRA_FIELDS> } (its own "kind" field is
// stored as ev_kind, since "kind" tags the item type).

import { APP_CRED_OPS, BENIGN_CHILDREN, KV_READ_OPS, PRIV_OPS, SHELL_PROCS, stripIpPort, subnetOf,
  uaFamily } from "./config.js";
import { splitUrl, template, memo } from "./route.js";
import { setExtraParser, parseTime, inc, truthy } from "./parser.js";
import { pyre } from "./pyre.js";
import { pyStrip, lower, upper, pyInt, cmpStr, pyCmp, sortedBy, cpLen } from "./pystr.js";
import { PyFloat, pyLoads } from "./pyjson.js";
import { reprFloat } from "./pyfmt.js";
import { blake2bHex, utf8 } from "./hash.js";
import * as cisa from "./cisa.js";
import * as M from "./marks.js";
import { tap } from "./artex.js";

export const SOURCES = ["mde_proc", "kv", "aad_audit", "aad_signin", "graph"];
export const STAGE_OF = { mde_proc: "foothold", kv: "credential_access", aad_audit: "privilege",
  aad_signin: "credential_attack", graph: "cloud_recon" };
export const TARGETS_CAP = 64, EXAMPLES = 5, PROFILE_NETS = 16, PROFILE_CHILDREN = 32;
export const PROFILE_KEYS = 1_000_000;
export const EXTRA_FIELDS = ["id", "source", "ev_kind", "ts", "ip", "actor", "device", "target",
  "parent", "detail", "ok", "ioc", "marks"];
export const MARKS_ONLY = ["aks_audit", "dns"];         // marks-only sources (design 0.1.7 7.4)
export const MARK_KINDS = new Set(["mark", "mark_id"]);

/** An ExtraEvent from positional values (Python field order) */
export function extraEvent(id, source, evKind, ts, ip = "", actor = "", device = "", target = "",
  parent = "", detail = "", ok = true, ioc = "", marks = "") {
  return { kind: "x", id, source, ev_kind: evKind, ts, ip, actor, device, target, parent, detail, ok, ioc, marks };
}

const APP_CRED_LOWER = new Set([...APP_CRED_OPS].map((x) => lower(x).replaceAll("\u2013", "-")));
const PRIV_LOWER = new Set([...PRIV_OPS].map(lower));
const KV_READ_LOWER = new Set([...KV_READ_OPS].map(lower));
const GRAPH_VERSION = pyre(String.raw`^/(v1\.0|beta)(?=/|$)`, "i");

const isDict = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof PyFloat);
const own = (d, k) => (isDict(d) && Object.hasOwn(d, k) ? d[k] : null);
const nn = (v) => (v === undefined ? null : v);

// ----------------------------------------------------------------------- field access

function lowerMap(d) {
  const m = new Map();
  for (const [k, v] of Object.entries(d)) m.set(lower(k), v);   // later spellings win, as a dict comprehension does
  return m;
}

function getf(d, low, ...names) {
  for (const n of names) {
    const v = nn(own(d, n));
    if (v !== null) return v;
  }
  if (!low.length) low.push(lowerMap(d));
  const m = low[0];
  for (const n of names) {
    const v = m.has(lower(n)) ? nn(m.get(lower(n))) : null;
    if (v !== null) return v;
  }
  return null;
}

/** extras._s: str stripped; int/float/bool as str(); anything else '' */
export function s_(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return pyStrip(v);
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : reprFloat(v);
  if (typeof v === "bigint") return v.toString();
  if (v instanceof PyFloat) return reprFloat(v.v);
  return "";
}

function propsOf(rec) {
  let p = nn(own(rec, "properties"));
  if (p === null) {
    p = nn(own(rec, "Properties"));
    if (p === null) return rec;
  }
  if (typeof p === "string") {
    try { p = pyLoads(p[0] === "\ufeff" ? p.slice(1) : p); } catch { return {}; }
  }
  return isDict(p) ? p : {};
}

function unquoteJ(v) {
  let s = pyStrip(s_(v));
  for (let r = 0; r < 2; r++) {
    if (s.length >= 2 && '["'.includes(s[0]) && ']"'.includes(s[s.length - 1])) s = pyStrip(s.slice(1, -1));
  }
  return s;
}

function detailAppId(details) {
  for (const d of iterOf(details)) {
    if (isDict(d) && lower(s_(own(d, "key"))) === "appid") return unquoteJ(own(d, "value"));
  }
  return "";
}

/** `for x in v or ()` for a decoded value: lists, dict keys, string characters */
function iterOf(v) {
  if (!truthy(v)) return [];
  if (Array.isArray(v)) return v;
  if (typeof v === "string") return Array.from(v);
  if (isDict(v)) return Object.keys(v);
  throw new TypeError("not iterable");
}

function targetAppId(t) {
  for (const k of ["appId", "AppId", "appid"]) if (s_(own(t, k))) return s_(t[k]);
  for (const mp of iterOf(own(t, "modifiedProperties"))) {
    if (isDict(mp) && lower(s_(own(mp, "displayName"))) === "appid") {
      const v = unquoteJ(own(mp, "newValue")) || unquoteJ(own(mp, "oldValue"));
      if (v) return v;
    }
  }
  return "";
}

const TIME_NAMES = [["p", ["Timestamp", "timeGenerated", "TimeGenerated", "createdDateTime", "activityDateTime"]],
  ["r", ["time", "Time", "TimeGenerated"]]];
function timeOf(rec, props) {
  for (const [lvl, names] of TIME_NAMES) {
    const d = lvl === "p" ? props : rec;
    for (const n of names) {
      const v = own(d, n);
      if (typeof v === "string") {
        const t = parseTime(v);
        if (t !== null && t !== undefined) return t;
      }
    }
  }
  return null;
}

const proc = memo((name) => {
  const n = name.replaceAll("\\", "/");
  return lower(pyStrip(n.slice(n.lastIndexOf("/") + 1)));
}, 4096);

function isWeb(name, procs) {
  if (!name) return false;
  const exact = new Set(procs.filter((p) => !p.endsWith("*")).map(lower));
  const prefixes = procs.filter((p) => p.endsWith("*")).map((p) => lower(p.slice(0, -1)));
  return exact.has(name) || prefixes.some((p) => name.startsWith(p));
}

const device = memo((name) => (name ? lower(pyStrip(name)).split(".")[0] : ""), 16384);

// ------------------------------------------------------------------------------- verbs

const VERB_RE = pyre(
  String.raw`(?P<download>(?:\bcurl(?:\.exe)?|\bwget(?:\.exe)?|\binvoke-webrequest|\biwr|\bbitsadmin(?:\.exe)?)` +
  String.raw`\b[^\n]*?https?://|\bcertutil(?:\.exe)?\b[^\n]*-urlcache)` +
  String.raw`|(?P<imds>169\.254\.169\.254|/metadata/identity)` +
  String.raw`|(?P<encoded>\s-(?:e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|[A-Za-z0-9+/]{120,}={0,2})` +
  String.raw`|(?P<persistence>\bschtasks(?:\.exe)?\b[^\n]*/create|\breg(?:\.exe)?\s+add\b|\bsc(?:\.exe)?\s+create\b)` +
  String.raw`|(?P<recon>\b(?:whoami|nltest|ipconfig|systeminfo|tasklist|quser|hostname|net1?)(?:\.exe)?\b)`,
  "i", "g");
const RECON_CHILDREN = new Set(["whoami.exe", "net.exe", "net1.exe", "nltest.exe", "ipconfig.exe",
  "systeminfo.exe", "tasklist.exe", "quser.exe", "hostname.exe", "whoami", "hostname", "id", "uname"]);
const DOWNLOAD_CHILDREN = new Set(["certutil.exe", "bitsadmin.exe"]);
import { lastgroup } from "./pyre.js";
import { cpSlice } from "./pystr.js";

/** Sorted verbs of a process event (the command line is read here only, never kept). */
export function verbsOf(child, cmd) {
  const out = new Set();
  if (SHELL_PROCS.has(child)) out.add("shell");
  if (RECON_CHILDREN.has(child)) out.add("recon");
  if (cmd) for (const m of cpSlice(cmd, 0, 8192).matchAll(VERB_RE)) out.add(lastgroup(m));
  if (DOWNLOAD_CHILDREN.has(child) && !out.has("download") && cmd && lower(cmd).includes("http")) out.add("download");
  return [...out].sort(cmpStr);
}
export const QUALIFYING_VERBS = new Set(["shell", "download", "encoded", "imds", "persistence"]);

// ------------------------------------------------------------------------------ parsing

const nameHash = (name) => "h:" + blake2bHex(utf8(name, "strict"), 6);

function identity(claim) {
  if (!isDict(claim)) return "";
  const low = lowerMap(claim);
  const g = (k) => (low.has(k) ? low.get(k) : null);
  const or = (a, b) => (truthy(a) ? a : b);
  const parts = [];
  const oid = s_(or(g("oid"), g("http://schemas.microsoft.com/identity/claims/objectidentifier")));
  if (oid) parts.push("oid:" + lower(oid));
  const app = s_(or(g("appid"), g("azp")));
  if (app) parts.push("app:" + lower(app));
  const upn = s_(or(g("upn"), g("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")));
  if (upn) parts.push("upn:" + lower(upn));
  return parts.join(",");
}

function kvObject(oid, cfg) {
  if (!oid) return "";
  const i = oid.indexOf("://");
  let rest = i < 0 ? oid : oid.slice(i + 3);
  const q = rest.indexOf("?");
  if (q >= 0) rest = rest.slice(0, q);
  const p = rest.split("/");
  if (p.length >= 3) {
    const kind = lower(p[1]);
    let name = p[2];
    if (cfg.extras_hash_names) name = nameHash(name);
    return `${kind}/${name}`;
  }
  return "";
}

const tsStr = (ts) => reprFloat(ts);
const orv = (a, b) => (truthy(a) ? a : b);

function mde(rec, props, cfg, stats, force = false) {
  const low = [];
  const parent = proc(s_(getf(props, low, "InitiatingProcessFileName")));
  const gparent = proc(s_(getf(props, low, "InitiatingProcessParentFileName")));
  const procs = [...cfg.web_server_procs];
  let web;
  if (isWeb(parent, procs)) web = parent;
  else if (isWeb(gparent, procs)) web = gparent;
  else if (force) web = parent;
  else { inc(stats, "extras_rejected_parent"); return null; }
  const child = proc(s_(getf(props, low, "FileName")));
  if ((!child || BENIGN_CHILDREN.has(child)) && !force) { inc(stats, "extras_rejected_child"); return null; }
  const ts = timeOf(rec, props);
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const dev = device(s_(getf(props, low, "DeviceName")));
  const verbs = verbsOf(child, s_(getf(props, low, "ProcessCommandLine")));
  const rid = s_(getf(props, low, "ReportId"));
  const eid = rid ? `mde|${s_(getf(props, low, "DeviceId"))}|${rid}` : `mde|${dev}|${tsStr(ts)}|${child}|${parent}`;
  const acct = lower(s_(getf(props, low, "AccountName")));
  const via = parent !== web ? parent : "";
  return extraEvent(eid, "mde_proc", force ? "ioc_event" : "proc_spawn", ts, "", acct, dev, child, web,
    verbs.join(",") + (via ? `;via=${via}` : ""), true);
}

function kv(rec, props, cfg, stats, force = false) {
  const rid = s_(orv(own(rec, "resourceId"), own(rec, "ResourceId")));
  if (!upper(rid).includes("/VAULTS/") && !force) { inc(stats, "extras_rejected_kv_resource"); return null; }
  const op = s_(orv(own(rec, "operationName"), own(rec, "OperationName")));
  const lo = lower(op);
  if (!KV_READ_LOWER.has(lo) && !force) { inc(stats, "extras_rejected_kv_op"); return null; }
  const ts = timeOf(rec, props);
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const low = [];
  const code = s_(getf(props, low, "httpStatusCode")) || s_(own(rec, "resultSignature"));
  const ok = ["", "OK", "200", "Success"].includes(code) || code.startsWith("2");
  const r = rid.replace(/\/+$/, "");
  const vault = lower(r.slice(r.lastIndexOf("/") + 1));
  const ip = stripIpPort(s_(orv(own(rec, "callerIpAddress"), own(rec, "CallerIPAddress"))));
  const ident = orv(orv(own(rec, "identity"), own(rec, "Identity")), {});
  if (!isDict(ident) && typeof ident !== "string" && !Array.isArray(ident)) throw new TypeError("identity");
  const actor = identity(isDict(ident) ? own(ident, "claim") : {});
  const obj = kvObject(s_(getf(props, low, "id")), cfg);
  const corr = s_(orv(own(rec, "correlationId"), own(rec, "CorrelationId")));
  const kind = force ? "ioc_event" : lo.includes("list") ? "secret_list" : "secret_read";
  const eid = corr ? `kv|${corr}|${op}|${obj}` : `kv|${vault}|${tsStr(ts)}|${op}|${obj}|${actor}`;
  return extraEvent(eid, "kv", kind, ts, ip, actor, vault, obj, "", op, ok);
}

function audit(rec, props, cfg, stats, force = false) {
  const low = [];
  const op = s_(getf(props, low, "activityDisplayName")) || s_(own(rec, "operationName"));
  const lo = lower(op).replaceAll("\u2013", "-");
  let kind;
  if (force) kind = "ioc_event";
  else if (APP_CRED_LOWER.has(lo)) kind = "app_credential_added";
  else if (PRIV_LOWER.has(lo)) kind = "privilege_change";
  else { inc(stats, "extras_rejected_audit_op"); return null; }
  const ts = timeOf(rec, props);
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const by = orv(getf(props, low, "initiatedBy"), {});
  const actor = [];
  let ip = "";
  if (isDict(by)) {
    const u = isDict(own(by, "user")) ? by.user : null;
    const a = isDict(own(by, "app")) ? by.app : null;
    if (truthy(u)) {
      if (s_(own(u, "id"))) actor.push("oid:" + lower(s_(u.id)));
      if (s_(own(u, "userPrincipalName"))) actor.push("upn:" + lower(s_(u.userPrincipalName)));
      ip = s_(own(u, "ipAddress"));
    }
    if (truthy(a)) {
      if (s_(own(a, "servicePrincipalId"))) {
        actor.push("sp:" + lower(s_(a.servicePrincipalId)));
        actor.push("oid:" + lower(s_(a.servicePrincipalId)));
      }
      if (s_(own(a, "appId"))) actor.push("app:" + lower(s_(a.appId)));
      ip = ip || s_(own(a, "ipAddress"));
    }
  }
  const targets = [];
  const trsAll = getf(props, low, "targetResources");
  const trs = (truthy(trsAll) ? (Array.isArray(trsAll) ? trsAll.slice(0, 4) : sliceAny(trsAll, 4)) : []).filter(isDict);
  const recApp = detailAppId(getf(props, low, "additionalDetails"));
  const nApps = trs.filter((t) => lower(s_(own(t, "type"))) === "application").length;
  for (const t of trs) {
    const tid = lower(s_(own(t, "id")));
    const ttype = lower(s_(own(t, "type")));
    if (!tid) continue;
    if (ttype === "application") {
      targets.push("appobj:" + tid);
      const appId = targetAppId(t) || (nApps === 1 ? recApp : "");
      if (appId) targets.push("app:" + lower(appId));
    } else {
      targets.push("sp:" + tid);
      targets.push("oid:" + tid);
    }
  }
  const res = lower(s_(getf(props, low, "result")));
  const pid = s_(getf(props, low, "id")) || s_(getf(props, low, "correlationId"));
  const eid = pid ? `audit|${pid}|${op}` : `audit|${tsStr(ts)}|${op}|${targets.join(",")}`;
  return extraEvent(eid, "aad_audit", kind, ts, stripIpPort(ip), actor.join(","), "",
    targets.join(","), "", op, res === "" || res === "success");
}

function sliceAny(v, n) {
  if (typeof v === "string") return Array.from(v).slice(0, n);
  throw new TypeError("unsliceable");
}

/** Python int() of a decoded value (TypeError for non-numbers, ValueError -> null) */
function intOf(v) {
  if (typeof v === "number") return Math.trunc(v);
  if (v instanceof PyFloat) return Math.trunc(v.v);
  if (typeof v === "bigint") return Number(v);
  if (v === true) return 1;
  if (v === false) return 0;
  if (typeof v === "string") {
    const i = pyInt(v);
    return i === null ? null : Number(i);
  }
  throw new TypeError("int()");
}

function signin(rec, props, cfg, stats) {
  const ts = timeOf(rec, props);
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const low = [];
  const ip = stripIpPort(s_(getf(props, low, "ipAddress")) || s_(own(rec, "callerIpAddress")));
  const status = getf(props, low, "status");
  let code = 0;
  if (isDict(status)) {
    try {
      const c = intOf(orv(own(status, "errorCode"), 0));
      code = c === null ? 0 : c;
    } catch { code = 0; }
  } else {
    const c = intOf(s_(own(rec, "resultType")) || 0);
    code = c === null ? 0 : c;
  }
  const upn = lower(s_(getf(props, low, "userPrincipalName")));
  const sp = lower(s_(getf(props, low, "servicePrincipalId")));
  const actor = [upn ? "upn:" + upn : "", sp ? "sp:" + sp : ""].filter(Boolean).join(",");
  const app = lower(s_(getf(props, low, "appId")));
  const pid = s_(getf(props, low, "id"));
  const eid = pid ? `signin|${pid}` : `signin|${tsStr(ts)}|${ip}|${actor}`;
  const fam = uaFamily(s_(getf(props, low, "userAgent")));
  return extraEvent(eid, "aad_signin", code ? "signin_failed" : "signin_ok", ts, ip, actor, "", app,
    "", `${code};${fam}`, code === 0);
}

function graph(rec, props, cfg, stats) {
  const ts = timeOf(rec, props);
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const low = [];
  const uri = s_(getf(props, low, "requestUri", "RequestUri"));
  let path = uri ? splitUrl(uri)[1] : "";
  path = path.replace(GRAPH_VERSION, "") || "/";
  const method = upper(s_(getf(props, low, "requestMethod", "RequestMethod"))) || "GET";
  const route = template(path)[0];
  let status = intOf(s_(getf(props, low, "responseStatusCode", "ResponseStatusCode")) || 0);
  if (status === null) status = 0;
  const ip = stripIpPort(s_(getf(props, low, "ipAddress", "IPAddress")));
  const app = lower(s_(getf(props, low, "appId", "AppId")));
  const sp = lower(s_(getf(props, low, "servicePrincipalId", "ServicePrincipalId")));
  const uid = lower(s_(getf(props, low, "userId", "UserId")));
  const actor = [app ? "app:" + app : "", sp ? "sp:" + sp : "", uid ? "oid:" + uid : ""].filter(Boolean).join(",");
  const rid = s_(getf(props, low, "requestId", "RequestId"));
  const eid = rid ? `graph|${rid}` : `graph|${tsStr(ts)}|${ip}|${method} ${route}`;
  const res = blake2bHex(utf8(lower(path), "strict"), 6);
  return extraEvent(eid, "graph", "graph_call", ts, ip, actor, "", `${method} ${route}`, res,
    String(status), (status >= 200 && status < 400) || status === 0);
}

// ----------------------------------------------------------------- marks (design 0.1.7)

const KEY_DISPLAY = /(?:^|[[,])DisplayName=([^,\]]{0,200})/u;
const AUDIT_NAME_PROPS = new Set(["displayname", "keydisplayname"]);
export const NEWVALUE_MAX = 8192;                  // review R4
const DNS_PROXY = /DNS Request: [^ ]+ - [0-9]+ ([A-Z0-9]+) IN ([^ ]+) /;

const EXCL = new WeakMap();
function exclOf(cfg) {
  const x = cfg.worker_excl_extra;
  if (!x || !x.length) return null;
  let e = EXCL.get(x);
  if (e === undefined) EXCL.set(x, e = new Set(x));
  return e;
}

/** extras._json_value: modifiedProperties[].newValue, JSON text parsed (bounded, R4) */
function jsonValue(v, stats) {
  if (typeof v === "string") {
    if (cpLen(v) > NEWVALUE_MAX) { inc(stats, "marks_newvalue_skipped"); return null; }
    const t = pyStrip(v);
    const c = t.slice(0, 1);
    if (c === '"' || c === "[" || c === "{") {
      try { return pyLoads(t); } catch { return v; }
    }
  }
  return v;
}

const first16 = (v) => {
  if (!truthy(v)) return [];
  if (Array.isArray(v)) return v.slice(0, 16);
  if (typeof v === "string") return Array.from(v).slice(0, 16);
  throw new TypeError("not sliceable");
};

/** extras._audit_names (6.2 with R4): target display names; DisplayName / KeyDisplayName values and
 * the DisplayName members of KeyDescription entries; key ids, hints and types never read */
function auditNames(props, stats) {
  const out = [];
  const trs = getf(props, [], "targetResources");
  if (!Array.isArray(trs)) return out;
  for (const t of trs.slice(0, 4)) {
    if (!isDict(t)) continue;
    const dn = own(t, "displayName");
    if (typeof dn === "string" && dn) out.push(dn);
    for (const mp of first16(own(t, "modifiedProperties"))) {
      if (!isDict(mp)) continue;
      const nm = lower(s_(own(mp, "displayName")));
      if (AUDIT_NAME_PROPS.has(nm)) {
        let v = jsonValue(nn(own(mp, "newValue")), stats);
        if (Array.isArray(v)) v = v.length ? v[0] : null;
        if (typeof v === "string" && v) out.push(v);
      } else if (nm === "keydescription") {
        const v = jsonValue(nn(own(mp, "newValue")), stats);
        for (let e of (Array.isArray(v) ? v : []).slice(0, 16)) {
          if (typeof e === "string") {
            const dm = KEY_DISPLAY.exec(e);
            if (dm !== null) {
              if (dm[1]) out.push(dm[1]);
              continue;
            }
            e = jsonValue(e, stats);
          }
          if (isDict(e)) {
            const d = Object.hasOwn(e, "DisplayName") ? e.DisplayName : own(e, "displayName");
            if (typeof d === "string" && d) out.push(d);
          }
        }
      }
    }
  }
  return out;
}

/** extras._kv_name: the raw object name of a Key Vault record */
function kvName(props) {
  const low = [];
  let oid = s_(getf(props, low, "id"));
  if (!oid) oid = s_(getf(props, low, "requestUri"));
  if (!oid) return "";
  const i = oid.indexOf("://");
  let rest = i < 0 ? oid : oid.slice(i + 3);
  const q = rest.indexOf("?");
  if (q >= 0) rest = rest.slice(0, q);
  const p = rest.split("/");
  return p.length >= 3 ? p[2] : "";
}

/** extras.record_marks: the marks of an extras record's named fields */
export function recordMarks(rec, props, cat, cfg, stats) {
  if (!cfg.marks_enabled) return "";
  const low = [];
  const ex = exclOf(cfg);
  if (cat === "mde_proc") {
    const texts = ["ProcessCommandLine", "FolderPath", "InitiatingProcessCommandLine", "FileName"]
      .map((k) => s_(getf(props, low, k)));
    return M.textMarks(texts, { excl: ex, stats });
  }
  if (cat === "kv") {
    const name = kvName(props);
    const m = M.textMarks([name], { excl: ex, stats });
    if (cfg.extras_hash_names) return M.hashNames(m, nameHash);
    return M.withPrefixes(m, [name]);
  }
  if (cat === "aad_audit") {
    const names = auditNames(props, stats);
    const m = M.textMarks(names, { excl: ex, stats });
    if (cfg.extras_hash_names) return M.hashNames(m, nameHash);
    return M.withPrefixes(m, names);
  }
  if (cat === "aks_audit") {
    const a = aksFields(rec, props);
    if (a === null) return "";
    const m = M.textMarks([a.name, a.namespace, a.path], { excl: ex, stats });
    return m ? M.withPrefixes(m, [a.namespace, a.name]) : "";
  }
  if (cat === "dns") {
    const qn = dnsFields(rec, props)[0];
    const m = M.textMarks([qn], { excl: ex, stats });
    return m ? M.withPrefixes(m, [qn.split(".")[0]]) : "";
  }
  return "";
}

function aksEvent(rec, props) {
  let log = isDict(props) ? nn(own(props, "log")) : null;
  if (log === null) log = Object.hasOwn(rec, "log_s") ? nn(rec.log_s) : nn(own(rec, "log"));
  if (typeof log === "string" && log) {
    let ev;
    try { ev = pyLoads(log); } catch { return null; }
    return isDict(ev) ? ev : null;
  }
  if (isDict(log)) return log;
  return null;
}

function unjson(v) {
  if (typeof v === "string" && (v[0] === "{" || v[0] === "[")) {
    try { return pyLoads(v); } catch { return v; }
  }
  return v;
}

const splitQ = (u) => u.split("?")[0];

/** extras._aks_fields: requestObject and responseObject are never read */
function aksFields(rec, props) {
  const ev = aksEvent(rec, props);
  let ref, user, ips, st, uri, aid, verb, tt;
  if (ev !== null) {
    ref = isDict(own(ev, "objectRef")) ? ev.objectRef : {};
    user = isDict(own(ev, "user")) ? ev.user : {};
    ips = nn(own(ev, "sourceIPs"));
    st = isDict(own(ev, "responseStatus")) ? ev.responseStatus : {};
    uri = s_(own(ev, "requestURI"));
    aid = s_(own(ev, "auditID"));
    verb = s_(own(ev, "verb"));
    tt = s_(orv(own(ev, "stageTimestamp"), own(ev, "requestReceivedTimestamp")));
  } else {
    const low = [];
    ref = unjson(getf(rec, low, "ObjectRef"));
    user = unjson(getf(rec, low, "User"));
    ips = unjson(getf(rec, low, "SourceIps"));
    st = unjson(getf(rec, low, "ResponseStatus"));
    uri = s_(getf(rec, low, "RequestUri"));
    aid = s_(getf(rec, low, "AuditId"));
    verb = s_(getf(rec, low, "Verb"));
    tt = "";
    if (!truthy(ref) && !uri && !verb) return null;
    ref = isDict(ref) ? ref : {};
    user = isDict(user) ? user : {};
    st = isDict(st) ? st : {};
  }
  let ip = "";
  if (Array.isArray(ips) && ips.length) ip = s_(ips[0]);
  else if (typeof ips === "string") ip = pyStrip(ips.split(",")[0]);
  const code = nn(own(st, "code"));
  return { name: s_(own(ref, "name")), namespace: s_(own(ref, "namespace")), resource: s_(own(ref, "resource")),
    verb, user: s_(own(user, "username")), ip: stripIpPort(ip),
    status: typeof code === "number" && Number.isInteger(code) ? code : 0,
    path: splitQ(uri), id: aid, ts_text: tt };
}

const isDigits = (x) => /^\p{Nd}+$/u.test(x);

/** extras._dns_fields: [query name, response code, query type, source IP] */
function dnsFields(rec, props) {
  const low = [];
  const src = truthy(props) ? props : rec;
  const qn = s_(getf(src, low, "QueryName"));
  if (qn) {
    const rc = getf(src, low, "ResponseCode");
    let rcode;
    if (typeof rc === "number" || rc instanceof PyFloat || (typeof rc === "string" && isDigits(rc))) {
      const iv = typeof rc === "string" ? pyInt(rc) : Math.trunc(Number(rc instanceof PyFloat ? rc.v : rc));
      const n = typeof iv === "bigint" ? iv : BigInt(iv);
      rcode = n === 3n ? "NXDOMAIN" : n.toString();
    } else rcode = upper(s_(rc));
    const ip = s_(orv(getf(src, low, "SourceIpAddress"), getf(src, low, "SourceIp")));
    return [qn.replace(/\.+$/, ""), rcode, upper(s_(getf(src, low, "QueryType"))), stripIpPort(ip)];
  }
  const msg = s_(isDict(props) ? orv(own(rec, "msg_s"), own(props, "msg")) : own(rec, "msg_s"));
  const m = msg ? DNS_PROXY.exec(msg) : null;
  if (m === null) return ["", "", "", ""];
  const rcode = msg.includes(" NXDOMAIN ") ? "NXDOMAIN" : "";
  const head = msg.split(" - ")[0];
  const ip = head ? stripIpPort(head.slice(head.lastIndexOf(" ") + 1)) : "";
  return [m[2].replace(/\.+$/, ""), rcode, m[1], ip];
}

function aks(rec, props, cfg, stats) {
  const a = aksFields(rec, props);
  if (a === null) { inc(stats, "extras_bad_record"); return null; }
  const m = recordMarks(rec, props, "aks_audit", cfg, stats);
  if (!m) { inc(stats, "extras_rejected_aks"); return null; }
  let ts = timeOf(rec, props);
  if (ts === null && a.ts_text) ts = parseTime(a.ts_text) ?? null;
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const u = a.user;
  const SA = "system:serviceaccount:";
  const actor = u.startsWith(SA) ? "sa:" + u.slice(SA.length) : u ? "upn:" + lower(u) : "";
  const eid = "aks|" + (a.id || `${tsStr(ts)}|${a.verb}|${a.resource}`);
  return extraEvent(eid, "aks_audit", "mark", ts, a.ip, actor, "", a.resource, "", `${a.verb};${a.status}`,
    a.status < 400, "", m);
}

function dns(rec, props, cfg, stats) {
  const [qn, rcode, qtype, ip] = dnsFields(rec, props);
  if (!qn) { inc(stats, "extras_bad_record"); return null; }
  const m = recordMarks(rec, props, "dns", cfg, stats);
  if (!m) { inc(stats, "extras_rejected_dns"); return null; }
  const ts = timeOf(rec, props);
  if (ts === null) { inc(stats, "extras_bad_time"); return null; }
  const qid = s_(orv(getf(truthy(props) ? props : rec, [], "QueryId"), ""));
  const n = M.parse(m).n;
  const eid = `dns|${tsStr(ts)}|${ip}|${qid}|${n.length ? `['${n[0]}']` : "[]"}`;
  return extraEvent(eid, "dns", "mark", ts, ip, "", "", qtype, "", rcode, rcode !== "NXDOMAIN", "", m);
}

const PARSERS = { mde_proc: mde, kv, aad_audit: audit, aad_signin: signin, graph, aks_audit: aks, dns };
const MARKED = new Set(["mde_proc", "kv", "aad_audit"]);

// The cheap rejects a CISA indicator overrides (DESIGN.md 26.3, the extras keep rule): a record
// with a text hit or a listed address in an IP field is kept as an "ioc_event" of its source.
export const KEEPABLE = new Set(["extras_rejected_parent", "extras_rejected_child",
  "extras_rejected_kv_resource", "extras_rejected_kv_op", "extras_rejected_audit_op"]);
const FORCE = new Set(["mde_proc", "kv", "aad_audit"]);
const update = (stats, c) => { for (const k of Object.keys(c)) inc(stats, k, c[k]); };

/**
 * One extra-source record -> ExtraEvent, or null (the reason counted in stats). With CISA rules
 * on, the event's `ioc` is the record's slot merged with the roles of its IP fields, and a
 * record a cheap reject would drop is kept as kind "ioc_event" when its slot or the IP-set test
 * hits (counted extras_kept_ioc).
 */
export function parseExtra(rec, cat, cfg, stats) {
  const fn = Object.hasOwn(PARSERS, cat) ? PARSERS[cat] : null;
  if (fn === null) { inc(stats, "extras_unknown_source"); return null; }
  let props = propsOf(rec);
  if (cat === "kv" && !truthy(props)) props = {};
  if (MARKS_ONLY.includes(cat)) {
    try {
      return fn(rec, props, cfg, stats);
    } catch (e) {
      if (!(e instanceof TypeError)) throw e;
      inc(stats, "extras_bad_record");
      return null;
    }
  }
  const m = cisa.forCfg(cfg);
  let tmp = {};
  try {
    const mk = MARKED.has(cat) ? recordMarks(rec, props, cat, cfg, tmp) : "";
    let ev = fn(rec, props, cfg, tmp);
    const cs = {};
    const sup = m !== null && cfg.cisa_suppress && cfg.cisa_suppress.length ? cisa.suppressMap(cfg.cisa_suppress) : null;
    const slot = m !== null ? cisa.recordSlot(m, rec, cat, cs, sup) : "";
    if (ev === null && FORCE.has(cat) && Object.keys(tmp).some((k) => tmp[k] && KEEPABLE.has(k))) {
      if (m !== null && (slot || m.ipsetHit(rec, cat))) {
        ev = fn(rec, props, cfg, {}, true);
        if (ev !== null) tmp = { extras_kept_ioc: 1 };
      } else if (mk) {
        const kc = M.keepClass(mk);
        if (kc) {
          ev = fn(rec, props, cfg, {}, true);
          if (ev !== null) {
            ev = { ...ev, ev_kind: kc };
            tmp = { [kc === "mark" ? "extras_kept_mark" : "extras_kept_mark_id"]: 1 };
          }
        }
      }
    }
    if (ev !== null && mk) ev = { ...ev, marks: mk };
    if (ev !== null && m !== null) {
      let roles = m.roles(rec, cat);
      if (roles.length && sup) roles = cisa.applySuppress(roles.join(";"), cat, sup, cs).split(";").filter(Boolean);
      const ioc = cisa.merge(slot, roles);
      if (ioc) {
        ev = { ...ev, ioc };
        inc(cs, "cisa_extras_events");
      }
      cisa.countHits(cs, cat, ioc);
    }
    update(stats, cs);
    update(stats, tmp);
    return ev;
  } catch (e) {
    if (!(e instanceof TypeError)) throw e;
    update(stats, tmp);
    inc(stats, "extras_bad_record");
    return null;
  }
}
setExtraParser(parseExtra);

// ------------------------------------------------------------------------------ episodes

/** The reduce key of an extra event */
export function episodeKey(ev) {
  const s = ev.source;
  if (s === "mde_proc") return `x:mde_proc|${ev.device}|${ev.parent}`;
  if (s === "kv") return `x:kv|${ev.device}|${ev.actor}|${ev.ip}`;
  if (s === "aad_signin") return `x:aad_signin|${ev.ip}`;
  if (s === "graph") return `x:graph|${ev.actor}|${ev.ip}`;
  return `x:aad_audit|${ev.id}`;
}

/** A FIFO with O(1) shift */
class Deque {
  constructor() { this.a = []; this.h = 0; }
  push(x) { this.a.push(x); }
  get length() { return this.a.length - this.h; }
  first() { return this.a[this.h]; }
  shift() {
    const x = this.a[this.h++];
    if (this.h > 1024 && this.h * 2 > this.a.length) { this.a = this.a.slice(this.h); this.h = 0; }
    return x;
  }
}

const cntSorted = (m) => [...m.keys()].sort((a, b) => (m.get(b) - m.get(a)) || cmpStr(a, b));

export const EPISODE_CISA_IDS = 16;

export class EpisodeAcc {
  constructor(source, key, window) {
    this.source = source; this.key = key; this.window = window;
    this.first = null; this.last = null;
    this.n = this.ok = this.fail = this.peak = this.fpeak = this.rpeak = 0;
    this.after_burst_ok = 0;
    this.win = new Deque(); this.fwin = new Deque(); this.rwin = new Deque();
    this.rcnt = new Map(); this.targets = new Map(); this.verbs = new Set();
    this.ips = new Map(); this.actors = new Map();
    this.device = ""; this.parent = "";
    this.ops = new Map(); this.ids = [];
    this.cx = null;                // cisa.SummaryAcc of the events with indicator hits
  }

  add(ev, cfg) {
    const ts = ev.ts;
    if (this.first === null) {
      this.first = ts;
      this.device = ev.device;
      this.parent = ev.source === "mde_proc" ? ev.parent : "";
    }
    this.last = this.last === null || ts > this.last ? ts : this.last;
    this.n++;
    if (this.ids.length < 3) this.ids.push(ev.id);
    const w = this.window;
    const dq = this.win;
    dq.push(ts);
    while (ts - dq.first() > w) dq.shift();
    if (dq.length > this.peak) this.peak = dq.length;
    if (ev.ok) {
      this.ok++;
      if (this.source === "aad_signin" && this.fpeak >= cfg.signin_fail_burst) this.after_burst_ok++;
    } else {
      this.fail++;
      const fq = this.fwin;
      fq.push(ts);
      while (ts - fq.first() > w) fq.shift();
      if (fq.length > this.fpeak) this.fpeak = fq.length;
    }
    const t = ev.target;
    if (t) {
      if (this.targets.has(t)) this.targets.set(t, this.targets.get(t) + 1);
      else if (this.targets.size < TARGETS_CAP) this.targets.set(t, 1);
      if (this.source === "graph") this.routes(ts, ev.parent || t, cfg.agentic_window);
    }
    if (ev.source === "mde_proc" && ev.detail) {
      const head = ev.detail.split(";")[0];
      for (const v of head.split(",")) if (v) this.verbs.add(v);
    }
    if (ev.ip && this.ips.size < 8) this.ips.set(ev.ip, (this.ips.get(ev.ip) || 0) + 1);
    if (ev.actor && this.actors.size < 8) this.actors.set(ev.actor, (this.actors.get(ev.actor) || 0) + 1);
    if ((ev.source === "kv" || ev.source === "aad_audit") && ev.detail && this.ops.size < 16) {
      this.ops.set(ev.detail, (this.ops.get(ev.detail) || 0) + 1);
    }
    if (ev.ioc) {
      const m = cisa.forCfg(cfg);
      if (m !== null) {
        if (this.cx === null) this.cx = new cisa.SummaryAcc(m, EPISODE_CISA_IDS);
        const au = cisa.authorizer(cfg);
        this.cx.add(ev.ioc, ev.source, ts, au.size > 0 && au.test(ev.ip, ev.actor, "", ts));
      }
    }
  }

  routes(ts, route, window) {
    const dq = this.rwin, c = this.rcnt;
    dq.push([ts, route]);
    c.set(route, (c.get(route) || 0) + 1);
    while (ts - dq.first()[0] > window) {
      const [, k] = dq.shift();
      const n = c.get(k) - 1;
      if (n) c.set(k, n);
      else c.delete(k);
    }
    if (c.size > this.rpeak) this.rpeak = c.size;
  }

  /** (qualifies on its own, worth a novelty check). An episode with medium or strong CISA
   * indicators, or an attributed non-shared listed address, qualifies whatever its source */
  qualifies(cfg) {
    const r = this._qualifies(cfg);
    if (!r[0] && this.cx !== null && cisa.qualifies(this.cx.toDict())) r[0] = true;
    return r;
  }

  _qualifies(cfg) {
    const s = this.source;
    if (s === "mde_proc") {
      return [[...this.verbs].some((v) => QUALIFYING_VERBS.has(v)) || this.peak >= cfg.proc_velocity, this.targets.size > 0];
    }
    if (s === "kv") return [this.peak >= cfg.kv_burst || this.targets.size >= cfg.kv_distinct, this.n >= 3];
    if (s === "aad_audit") return [true, false];
    if (s === "aad_signin") return [this.fpeak >= cfg.signin_fail_burst, false];
    if (s === "graph") return [this.rpeak >= cfg.graph_burst_ops, false];
    return [false, false];
  }

  toDict() {
    const tg = cntSorted(this.targets);
    const ops = {};
    for (const k of [...this.ops.keys()].sort(cmpStr)) ops[k] = this.ops.get(k);
    return {
      source: this.source, key: this.key, stage: STAGE_OF[this.source],
      first: this.first, last: this.last, n: this.n, peak: this.peak,
      fail_peak: this.fpeak, route_peak: this.rpeak, ok: this.ok,
      fail: this.fail, success_after_burst: this.after_burst_ok,
      targets: this.targets.size, examples: tg.slice(0, EXAMPLES),
      children: this.source === "mde_proc" ? [...this.targets.keys()].sort(cmpStr).slice(0, PROFILE_CHILDREN) : [],
      verbs: [...this.verbs].sort(cmpStr),
      ips: cntSorted(this.ips), actors: cntSorted(this.actors),
      device: this.device, parent: this.parent, ops, ids: [...this.ids],
      ...(this.cx !== null ? { cisa: cisa.episodeCisa(this.cx.toDict()) } : {}),
    };
  }
}

function windowOf(source, cfg) {
  return { mde_proc: cfg.proc_window, kv: cfg.kv_window, aad_signin: cfg.signin_window }[source] ?? cfg.agentic_window;
}

function close(acc, cfg) {
  const d = acc.toDict();
  const [q, nov] = acc.qualifies(cfg);
  d.qualified = q;
  d.novelty = nov;
  return d;
}

/** Episodes of events sorted by (key, ts, id); every episode with qualified/novelty marks. */
export function* episodes(events, cfg, stats = {}) {
  let acc = null, key = null, prevId = null;
  const gap = cfg.idle_gap;
  for (const ev of events) {
    const k = episodeKey(ev);
    if (ev.id === prevId && k === key) { inc(stats, "extras_duplicates"); continue; }
    prevId = ev.id;
    if (acc !== null && (k !== key || ev.ts - acc.last > gap)) {
      yield close(acc, cfg);
      acc = null;
    }
    if (acc === null) {
      acc = new EpisodeAcc(ev.source, k, windowOf(ev.source, cfg));
      key = k;
    }
    acc.add(ev, cfg);
  }
  if (acc !== null) yield close(acc, cfg);
}

/** The reduce step of one partition: episodes, qualifying ones and novelty candidates. */
export function reduceEvents(events, cfg, stats, { presorted = false, signins = null, marks = null } = {}) {
  if (!presorted) events = sortedBy(events, (e) => [episodeKey(e), e.ts, e.id]);
  // marks (design 0.1.7 6.4): folded into `marks` (artex XMarks); "mark" / "mark_id" events
  // never become episodes
  events = tap(events, marks);
  let out = [];
  for (const d of episodes(events, cfg, stats)) {
    inc(stats, `episodes_${d.source}`);
    // the Threat IPs sign-in tally (splunk/DESIGN.md 23.3): every episode, qualifying or not
    if (signins !== null && d.source === "aad_signin") {
      const ip = d.key.slice("x:aad_signin|".length);
      if (ip) {
        const c = signins.get(ip);
        if (c === undefined) signins.set(ip, [d.fail, d.ok]);
        else { c[0] += d.fail; c[1] += d.ok; }
      }
    }
    if (d.qualified || d.novelty) out.push(d);
  }
  out = sortedBy(out, (d) => [d.first, d.key]);
  if (out.length > cfg.extras_max_events) {
    inc(stats, "extras_truncated", out.length - cfg.extras_max_events);
    out = out.slice(0, cfg.extras_max_events);
  }
  return out;
}

// --------------------------------------------------------------------------- the profile

const kvActor = (d) => `${d.device}|${d.actors.length ? d.actors[0] : ""}`;
const sd = (o, k, v) => (Object.hasOwn(o, k) ? o[k] : (o[k] = v));

/** The extras profile (section 13.9), updated in place and returned. */
export function learnProfile(profile, eps, cfg) {
  const kvt = sd(profile, "kv", {}), mdeT = sd(profile, "mde", {}), gr = sd(profile, "graph", {});
  for (const d of eps) {
    const s = d.source;
    if (s === "kv") {
      const nets = sd(kvt, kvActor(d), []);
      for (const ip of d.ips) {
        const n = ip ? subnetOf(ip) : "";
        if (n && !nets.includes(n) && nets.length < PROFILE_NETS) nets.push(n);
      }
    } else if (s === "mde_proc") {
      const ch = sd(mdeT, `${d.device}|${d.parent}`, []);
      for (const c of d.children) if (!ch.includes(c) && ch.length < PROFILE_CHILDREN) ch.push(c);
    } else if (s === "graph") {
      const nets = sd(gr, d.actors.length ? d.actors[0] : "", []);
      for (const ip of d.ips) {
        const n = ip ? subnetOf(ip) : "";
        if (n && !nets.includes(n) && nets.length < PROFILE_NETS) nets.push(n);
      }
    }
  }
  for (const t of [kvt, mdeT, gr]) {
    const ks = Object.keys(t);
    for (let i = 0; ks.length - i > PROFILE_KEYS; i++) delete t[ks[i]];
  }
  return profile;
}

/** A novelty candidate the profile has not seen */
export function isNovel(d, profile) {
  if (!profile || !Object.keys(profile).length) return false;
  if (d.source === "mde_proc") {
    const m = profile.mde || {};
    const k = `${d.device}|${d.parent}`;
    if (!Object.hasOwn(m, k)) return Object.keys(m).length > 0;
    return d.children.some((c) => !m[k].includes(c));
  }
  if (d.source === "kv") {
    const m = profile.kv || {};
    const k = kvActor(d);
    if (!Object.hasOwn(m, k)) return Object.keys(m).length > 0 && d.n >= 3;
    return d.n >= 3 && d.ips.some((ip) => ip && !m[k].includes(subnetOf(ip)));
  }
  return false;
}

/** Episodes that qualify on their own or by novelty against the profile */
export function qualifying(eps, profile) {
  const out = [];
  for (let d of eps) {
    if (d.qualified) out.push(d);
    else if (d.novelty && isNovel(d, profile)) {
      d = { ...d, qualified: true, why: "novel" };
      out.push(d);
    }
  }
  return out;
}
