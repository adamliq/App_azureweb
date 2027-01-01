// config.py: reference data, the user-agent and category helpers, and Config (defaults and
// field types from generated/config.json, written by webprint/jsexport.py).

import CONFIG_TABLE from "./generated/config.json" with { type: "json" };
import { pyre, pyFull } from "./pyre.js";
import { capitalize, pyStrip, lower, cpSlice, cmpStr } from "./pystr.js";
import { PyFloat } from "./pyjson.js";
export { subnetOf, stripIpPort, isBogon, NetClassifier, classifier } from "./net.js";
import { parseNet } from "./net.js";

export const CATEGORY_ALIASES = {
  frontdooraccesslog: "afd", frontdoorwebapplicationfirewalllog: "waf", gatewaylogs: "apim",
  apimanagementgatewaylogs: "apim", appservicehttplogs: "app", httplogs: "app",
  // Azure Application Gateway (0.1.7): Event Hub / AzureDiagnostics categories and the
  // resource-specific Log Analytics tables
  applicationgatewayaccesslog: "agw", agwaccesslogs: "agw",
  applicationgatewayfirewalllog: "agwf", agwfirewalllogs: "agwf",
};
export const WEB_CATEGORIES = ["afd", "waf", "apim", "app", "agw", "agwf"];
const WEB_CATEGORIES_016 = ["afd", "waf", "apim", "app"];
/** Front-tier semantics (WAF verdict, Bot Manager, waf_* signals): Front Door and Application
 * Gateway; AFD-only facts use AFD_ONLY_CATS (design 0.1.7 R40) */
export const FRONT_CATS = ["afd", "waf", "agw", "agwf"];
export const AFD_ONLY_CATS = ["afd", "waf"];
export const AGW_CATS = ["agw", "agwf"];
export const STATIC_EXT = new Set([".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
  ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".avif"]);
export const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
export const UNUSUAL_METHODS = new Set(["TRACE", "TRACK", "PROPFIND", "PROPPATCH", "MKCOL", "CONNECT",
  "DEBUG", "SEARCH", "COPY", "MOVE", "LOCK", "UNLOCK"]);
export const SENSITIVE_ROUTES = {
  env: String.raw`/\.env(\.[\w-]+)?$`,
  git: String.raw`/\.git(/|$)`,
  svn: String.raw`/\.(svn|hg|bzr)(/|$)`,
  aws: String.raw`/\.aws(/|$)`,
  ds_store: String.raw`/\.ds_store$`,
  wordpress: String.raw`/(wp-(admin|login\.php|content|includes|json)|xmlrpc\.php)`,
  phpmyadmin: String.raw`/(phpmyadmin|pma|myadmin|mysqladmin)(/|$)`,
  actuator: String.raw`/actuator(/|$)`,
  server_status: String.raw`/server-(status|info)(/|$)`,
  api_docs: String.raw`/(swagger(-ui)?(/|\.json|$)|api-docs(/|$)|openapi\.(json|ya?ml)$)`,
  admin: String.raw`/(admin|administrator|manager/html|console|_admin)(/|$)`,
  config: String.raw`/(web\.config|appsettings(\.\w+)?\.json|config\.(php|json|ya?ml)|\.htaccess|\.htpasswd)$`,
  cgi: String.raw`/cgi-bin/`,
  phpinfo: String.raw`/(phpinfo|info|test)\.php$`,
  backup: String.raw`\.(bak|old|orig|sql|sql\.gz|zip|tar|tar\.gz|tgz|7z|rar)$`,
  shell: String.raw`/(shell|cmd|c99|r57|wso|webshell)\.(php|aspx?|jsp)$`,
  aspnet_diag: String.raw`/(trace|elmah|glimpse)\.axd$`,
  aspnet_internal: String.raw`/(bin/[^/]+\.dll|app_data(/|$)|app_code(/|$)|app_globalresources(/|$))`,
};
export const SENSITIVE_EXCLUDE = [String.raw`^/\.well-known/`];
export const SENSITIVE_STEMS = ["wp-", "pma", "myadmin", "actuator", "server-", "swagger", "api-docs",
  "admin", "manager/html", "console", "cgi-bin", "app_data", "app_code", "app_globalresources"];
export const SECRET_FAMILIES = new Set(["env", "git", "svn", "aws", "config", "backup", "phpinfo",
  "server_status", "shell", "aspnet_diag", "aspnet_internal"]);
export const LOGIN_ROUTES = [String.raw`/(log-?in|sign-?in|logon|auth(enticate)?|session|wp-login\.php)(/|$|\.)`,
  String.raw`/(oauth2?/)?token(/|$)`, String.raw`/connect/token$`, String.raw`/account/(log-?in|sign-?in)`];
export const LOGIN_OPERATIONS = "(log-?in|sign-?in|token|auth)";
export const SCRIPT_EXT = new Set([".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cgi", ".pl"]);
export const APIM_KEY_ERRORS = new Set(["SubscriptionKeyNotFound", "SubscriptionKeyInvalid"]);
export const APIM_TOKEN_ERRORS = new Set(["TokenNotPresent", "TokenSignatureInvalid", "TokenExpired",
  "TokenInvalid", "TokenAudienceNotAllowed", "TokenIssuerNotAllowed", "ClientCertificateMissing"]);
export const APIM_QUOTA_ERRORS = new Set(["RateLimitExceeded", "QuotaExceeded"]);
export const HOSTILE_APIM_ERRORS = new Set([...APIM_KEY_ERRORS, ...APIM_TOKEN_ERRORS, ...APIM_QUOTA_ERRORS,
  "OperationNotFound", "IpAddressBlocked"]);
export const ORIGIN_AFD_ERRORS_PREFIX = "Origin";
export const HOSTILE_AFD_ERRORS = new Set(["InvalidRequest", "RestrictedIP", "ClientGeoBlocked"]);
export const HOSTILE_AGW_ERRORS = new Set(["ERRORINFO_INVALID_METHOD", "ERRORINFO_INVALID_REQUEST_URI",
  "ERRORINFO_REQUEST_URI_INVALID", "ERRORINFO_REQUEST_URI_TOO_LARGE", "ERRORINFO_INVALID_HEADER"]);

export const SCRIPTED_UA_SRC = String.raw`(?:^|[\s(;,])(` +
  String.raw`python-requests|python-httpx|python-urllib|httpx|aiohttp|requests|urllib3|` +
  String.raw`axios|node-fetch|undici|got|okhttp|go-http-client|reqwest|curl|wget|libwww-perl|` +
  String.raw`java-http-client|apache-httpclient|powershell|windowspowershell|` +
  String.raw`openai|anthropic|langchain|llamaindex|` +
  String.raw`roadtools|roadrecon|aadinternals|graphrunner|tokentactics|msal-python|bav2ropc|` +
  String.raw`node|headlesschrome|playwright|puppeteer|teamfiltration|artex(?:-[\w-]+)?|norma` +
  String.raw`)(?=[/\s;)]|$)`;
export const SCRIPTED_UA = pyre(SCRIPTED_UA_SRC, "i");
export const SCANNER_UA_SRC = String.raw`(sqlmap|nikto|nuclei|zgrab|masscan|wpscan|gobuster|ffuf|dirbuster|feroxbuster|` +
  String.raw`nmap scripting engine|acunetix|nessus|openvas|wfuzz|whatweb|jaeles|censysinspect|` +
  String.raw`expanse|xray)`;
export const SCANNER_UA = pyre(SCANNER_UA_SRC, "i");
const SCANNER_FULL = pyFull(SCANNER_UA_SRC, "i");
export const GOOD_BOTS_SRC = "(googlebot|bingbot|duckduckbot|applebot|yandexbot|baiduspider)";
export const GOOD_BOTS = pyre(GOOD_BOTS_SRC, "i");
const GOOD_FULL = pyFull(GOOD_BOTS_SRC, "i");
const HEALTH_SRC = String.raw`(?:edge health probe|alwayson|healthcheck/[\d.]+|` +
  String.raw`readyforrequest/[\d.]+(?: \([^()]*\))?|azure traffic manager endpoint monitor)`;
export const HEALTH_PROBE_FULL = pyFull(HEALTH_SRC, "i");

export const DEFAULT_AFD_BACKEND = ["147.243.0.0/16"];
export const DEFAULT_GOOD_BOT_CIDRS = ["66.249.64.0/19", "157.55.39.0/24", "207.46.13.0/24",
  "40.77.167.0/24", "2001:4860:4801::/48"];
export const SHARED_SUBSCRIPTIONS = ["unlimited", "master"];
export const ASPNET_KINDS = ["tilde", "axd", "diag", "wsdl", "bin", "viewstate"];
export const ASPNET_INDICATORS = {
  tilde: String.raw`~\d`, axd: String.raw`\.axd$`, diag: String.raw`/(trace|elmah|glimpse)\.axd$`,
  wsdl: String.raw`\.(asmx|svc)(/js|/jsdebug)?$`, bin: String.raw`/(bin|app_data|app_code|app_globalresources|aspnet_client)(/|$)`,
};
export const VIEWSTATE_KEYS = new Set(["__viewstate", "__eventvalidation", "__viewstategenerator"]);
export const WSDL_KEYS = new Set(["wsdl", "disco", "singlewsdl", "xsd"]);
export const STEP_SYMBOLS = ["X", "U", "C", "B", "M", "P", "A", "S", "l", "L", "K", "Q", "E", "N", "D", "W", "I", "R", "F"];
export const STAGES = ["recon", "probe", "exploit", "post"];
export const KILL_CHAIN = ["recon", "probe", "credential_attack", "exploit", "foothold", "privilege",
  "credential_access", "cloud_recon"];
export const HEALTH_ROUTES = String.raw`/(health|healthz|healthcheck|ready|readyz|live|livez|status|ping)(/|$)`;
export const MONITOR_UA = pyre(String.raw`(uptimerobot|pingdom|statuscake|site24x7|newrelicpinger|` +
  String.raw`datadog synthetics|azure traffic manager|gomezagent|checkly)`, "i");
export const DEFAULT_AGENT_UAS = ["artex", "norma/", "antifox"];
export const MOTIF_SHARDS = 16;
export const PERIOD_BASE = 0.01, PERIOD_RATIO = 1.08;
export const EXTRA_CATEGORY_ALIASES = {
  "advancedhunting-deviceprocessevents": "mde_proc", auditevent: "kv", auditlogs: "aad_audit",
  signinlogs: "aad_signin", noninteractiveusersigninlogs: "aad_signin",
  serviceprincipalsigninlogs: "aad_signin", managedidentitysigninlogs: "aad_signin",
  microsoftgraphactivitylogs: "graph",
  // marks-only sources (design 0.1.7 section 7.4): AKS control-plane audit and DNS queries
  "kube-audit": "aks_audit", "kube-audit-admin": "aks_audit", aksaudit: "aks_audit",
  aksauditadmin: "aks_audit",
  dnsquerylogs: "dns", azfwdnsquery: "dns", azurefirewalldnsproxy: "dns",
};
export const EXTRA_CATEGORIES = ["mde_proc", "kv", "aad_audit", "aad_signin", "graph", "aks_audit", "dns"];
const EXTRA_CATEGORIES_016 = ["mde_proc", "kv", "aad_audit", "aad_signin", "graph"];
export const MARKS_ONLY_SOURCES = ["aks_audit", "dns"];
export const WEB_SERVER_PROCS = ["w3wp.exe", "node", "node.exe", "java", "java.exe", "python", "python.exe",
  "python3", "dotnet", "dotnet.exe", "php-cgi.exe", "httpd", "tomcat*"];
export const SHELL_PROCS = new Set(["cmd.exe", "powershell.exe", "pwsh.exe", "pwsh", "bash", "sh", "dash"]);
export const BENIGN_CHILDREN = new Set(["csc.exe", "vbc.exe", "conhost.exe", "werfault.exe"]);
export const KV_READ_OPS = new Set(["SecretGet", "SecretList", "SecretListVersions", "KeyGet", "KeyList",
  "KeyDecrypt", "KeyUnwrap", "CertificateGet", "CertificateList"]);
export const APP_CRED_OPS = new Set(["Add service principal credentials",
  "Update application \u2013 Certificates and secrets management", "Add owner to application",
  "Add owner to service principal", "Add service principal"]);
export const PRIV_OPS = new Set(["Add member to role", "Add eligible member to role",
  "Add app role assignment to service principal", "Add delegated permission grant", "Consent to application"]);
export const BROWSERS = new Set(["Edge", "Chrome", "Firefox", "Safari", "Opera", "Mozilla"]);
const BROWSER_MARKERS = [["Edg/", "Edge"], ["EdgA/", "Edge"], ["EdgiOS/", "Edge"], ["OPR/", "Opera"],
  ["Firefox/", "Firefox"], ["FxiOS/", "Firefox"], ["Chrome/", "Chrome"], ["CriOS/", "Chrome"], ["Safari/", "Safari"]];
const FIRST_TOKEN = pyre(String.raw`[/\s(;]`);

// ---------------------------------------------------------------------------------- helpers

/** config.w3c_ua */
export function w3cUa(ua) {
  return ua.includes("+") && !ua.includes(" ") ? ua.replaceAll("+", " ") : ua;
}

const UAF = new Map(), UAFN = new Map();
/** config.ua_family */
export function uaFamily(ua) {
  const k = ua || "";
  let v = UAF.get(k);
  if (v !== undefined) return v;
  const u = w3cUa(pyStrip(k));
  if (!u || u === "-") v = "none";
  else if (HEALTH_PROBE_FULL.test(u)) v = "healthprobe";
  else v = clientFamily(u);
  if (UAF.size > 65536) UAF.clear();
  UAF.set(k, v);
  return v;
}

/** config.ua_family_not_probe */
export function uaFamilyNotProbe(ua) {
  const k = ua || "";
  let v = UAFN.get(k);
  if (v !== undefined) return v;
  const u = w3cUa(pyStrip(k));
  v = u && u !== "-" ? clientFamily(u) : "none";
  if (UAFN.size > 65536) UAFN.clear();
  UAFN.set(k, v);
  return v;
}

function clientFamily(ua) {
  let m = SCANNER_UA.exec(ua);
  if (m) return lower(m[1]);
  m = SCRIPTED_UA.exec(ua);
  if (m) return lower(m[1]);
  m = GOOD_BOTS.exec(ua);
  if (m) return capitalize(m[1]);
  if (ua.startsWith("Mozilla/")) {
    for (const [marker, name] of BROWSER_MARKERS) if (ua.includes(marker)) return name;
    return "Mozilla";
  }
  const first = ua.split(FIRST_TOKEN)[0];
  return cpSlice(first, 0, 64) || "other";
}

export const isScripted = (family) => SCRIPTED_UA.test(family);
export const isScanner = (family) => SCANNER_UA.test(family);
export const isBrowser = (family) => BROWSERS.has(family);
export const isHealthProbe = (ua) => !!ua && HEALTH_PROBE_FULL.test(w3cUa(pyStrip(ua)));

/** config.is_agent_ua */
export function isAgentUa(ua, agentUas) {
  if (!ua || !agentUas || !agentUas.length) return false;
  const low = lower(ua);
  return agentUas.some((a) => a && low.includes(lower(a)));
}

export const UA_CLASSES = ["browser", "scripted", "scanner", "goodbot", "agent", "headless", "app", "monitor",
  "healthprobe", "none"];
export const UA_CLASS_BIT = Object.fromEntries(UA_CLASSES.map((n, i) => [n, 1 << i]));
export const HEADLESS_FAMILIES = new Set(["headlesschrome", "playwright", "puppeteer"]);

const UAC = new Map();
/** config.ua_classes */
export function uaClasses(family) {
  let v = UAC.get(family);
  if (v !== undefined) return v;
  if (family === "none" || !family) v = UA_CLASS_BIT.none;
  else if (family === "healthprobe") v = UA_CLASS_BIT.healthprobe;
  else {
    let bits = 0;
    if (BROWSERS.has(family)) bits |= UA_CLASS_BIT.browser;
    if (SCANNER_FULL.test(family)) bits |= UA_CLASS_BIT.scanner;
    if (GOOD_FULL.test(family)) bits |= UA_CLASS_BIT.goodbot;
    if (isScripted(family)) bits |= UA_CLASS_BIT.scripted;
    if (HEADLESS_FAMILIES.has(lower(family))) bits |= UA_CLASS_BIT.headless;
    if (MONITOR_UA.test(family)) bits |= UA_CLASS_BIT.monitor;
    v = bits || UA_CLASS_BIT.app;
  }
  UAC.set(family, v);
  return v;
}

/** config.web_category */
const lookup = (tab, k) => (Object.hasOwn(tab, k) ? tab[k] : "");
export const webCategory = (raw) => raw ? lookup(CATEGORY_ALIASES, lower(pyStrip(String(raw)))) : "";
/** config.extra_category */
export const extraCategory = (raw) => raw ? lookup(EXTRA_CATEGORY_ALIASES, lower(pyStrip(String(raw)))) : "";

// ----------------------------------------------------------------------------------- Config

export const FIELDS = CONFIG_TABLE.fields;
export const WEBPRINT_VERSION = CONFIG_TABLE.webprint;
export const FIELD_TYPES = Object.fromEntries(FIELDS.map((f) => [f.name, f.type]));
export const EXEC_FIELDS = new Set(FIELDS.filter((f) => f.exec).map((f) => f.name));
export const KINDS = ["ip", "key", "user", "net", "origin"];

const clone = (v) => (v && typeof v === "object" ? JSON.parse(JSON.stringify(v)) : v);

function kindsSet(kinds) {
  const k = lower(pyStrip(kinds));
  if (k === "all") return null;
  return new Set(k.split(",").map((p) => pyStrip(p)).filter(Boolean));
}

const reprKeys = (o) => "[" + Object.keys(o).sort(cmpStr).map((k) => `'${k}'`).join(", ") + "]";

/**
 * config.check_cisa: an Error for a cisa_authorized entry without a cidr or identity (a user
 * agent is the attacker's to choose, so it can only narrow an entry) or a malformed
 * cisa_suppress entry.
 */
export function checkCisa(authorized, suppress) {
  const isObj = (e) => e !== null && typeof e === "object" && !Array.isArray(e);
  for (const e of authorized || []) {
    if (!isObj(e)) throw new Error(`cisa_authorized: not an object: ${JSON.stringify(e)}`);
    const unknown = Object.keys(e).filter((k) => !["cidr", "identity", "ua", "until"].includes(k));
    if (unknown.length) throw new Error(`cisa_authorized: unknown keys ${reprKeys(Object.fromEntries(unknown.map((k) => [k, 1])))}`);
    if (!e.cidr && !e.identity) throw new Error(`cisa_authorized: an entry needs a cidr or an identity (ua and until only narrow one): ${JSON.stringify(e)}`);
    if (e.cidr && parseNet(String(e.cidr)) === null) throw new Error(`cisa_authorized: not a network: ${JSON.stringify(e.cidr)}`);
  }
  for (const e of suppress || []) {
    if (!isObj(e) || typeof e.id !== "string" || !e.id.includes(":")) throw new Error(`cisa_suppress: an entry needs an id like c261455:432: ${JSON.stringify(e)}`);
    const unknown = Object.keys(e).filter((k) => !["id", "sources"].includes(k));
    if (unknown.length) {
      throw new Error(`cisa_suppress: unknown keys ${reprKeys(Object.fromEntries(unknown.map((k) => [k, 1])))} (suppression is per id and source; IR rows do not record which field matched)`);
    }
  }
}

export const REACTION_MODES = ["raise", "strict", "off"];

/** config.check_react: the reaction and High-fidelity settings (DESIGN.md 30) */
export function checkReact(c) {
  if (!(0 < c.react_script_s && c.react_script_s < c.react_llm_max_s)) throw new Error("react_script_s must be > 0 and below react_llm_max_s");
  if (!(0 <= c.react_cv_min && c.react_cv_min < c.react_cv_max)) throw new Error("react_cv_min must be >= 0 and below react_cv_max");
  if (!(0 < c.react_backoff_lo && c.react_backoff_lo < c.react_backoff_hi)) throw new Error("react_backoff_lo must be > 0 and below react_backoff_hi");
  for (const k of ["react_llm_share", "react_ok_fast_share", "react_fast_gap", "react_slow_share", "react_rephrase_share",
    "react_follow_share"]) {
    if (!(0 <= c[k] && c[k] <= 1)) throw new Error(`${k} must be in [0, 1]`);
  }
  if (!(-1 <= c.react_slow_delta && c.react_slow_delta <= 1)) throw new Error("react_slow_delta must be in [-1, 1] (-1: off)");
  if (!REACTION_MODES.includes(c.ai_reaction_mode)) throw new Error(`ai_reaction_mode must be one of ${REACTION_MODES.join(", ")}`);
  const hm = Math.trunc(c.hifi_min_families);
  if (!(1 <= hm && hm <= 3)) throw new Error("hifi_min_families must be in 1..3");
  for (const k of ["react_min_n", "react_ok_min", "react_rephrase_min", "react_follow_min", "react_follow_new_max",
    "react_mining_min", "hifi_web_min_signals"]) {
    if (Math.trunc(c[k]) < 1) throw new Error(`${k} must be at least 1`);
  }
  for (const k of ["pv_template_top", "pv_distinct_lo", "pv_distinct_min", "pv_struct_share",
    "pv_random_share", "pv_focus_share", "pv_sweep_share", "ua_rot_switch_share", "hset_rare_share"]) {
    if (!(0 <= c[k] && c[k] <= 1)) throw new Error(`${k} must be in [0, 1]`);
  }
  if (!(0 <= c.pv_h_lo && c.pv_h_lo < c.pv_h_hi && c.pv_h_hi <= 8)) throw new Error("pv_h_lo must be >= 0 and below pv_h_hi (<= 8)");
  for (const k of ["pv_min_n", "pv_react_min", "ua_rot_min_req", "ua_rot_min_distinct", "ua_rot_min_window",
    "ua_kmv_k", "ua_spike_hist", "ua_spike_min_hist"]) {
    if (Math.trunc(c[k]) < 1) throw new Error(`${k} must be at least 1`);
  }
  if (Math.trunc(c.ua_kmv_k) < 2) throw new Error("ua_kmv_k must be at least 2");
  for (const k of ["worker_show_min", "worker_strong_min", "worker_ns_max_ids", "worker_ns_min_ips",
    "marks_ids_max", "marks_report_max", "marks_extra_max"]) {
    if (Math.trunc(c[k]) < 1) throw new Error(`${k} must be at least 1`);
  }
  for (const k of ["worker_near", "worker_first_within_s", "worker_lifetime_s", "worker_multi_host_s"]) {
    if (c[k] < 0) throw new Error(`${k} must be >= 0`);
  }
  for (const x of c.worker_excl_extra || []) {
    if (typeof x !== "string" || !WORKER_ID.test(x)) throw new Error(`worker_excl_extra: not a worker id (i and 2-7 digits): ${JSON.stringify(x)}`);
  }
}
const WORKER_ID = /^i[0-9]{2,7}$/;
const sameList = (a, b) => Array.isArray(a) && a.length === b.length && a.every((x, i) => x === b[i]);

export class Config {
  constructor(d = {}) {
    for (const f of FIELDS) this[f.name] = clone(f.default);
    for (const [k, v] of Object.entries(d || {})) {
      if (k in FIELD_TYPES) this[k] = clone(v instanceof PyFloat ? v.v : v);
    }
    checkCisa(this.cisa_authorized, this.cisa_suppress);
    checkReact(this);
  }

  /** Every setting that can change a result (EXEC_FIELDS left out), in declaration order. */
  toDict() {
    const out = {};
    for (const f of FIELDS) if (!f.exec) out[f.name] = clone(this[f.name]);
    return out;
  }

  /** toDict with float fields wrapped (json.dumps writes "1800.0", as Python does). */
  toPyDict() {
    const out = {};
    for (const f of FIELDS) {
      if (f.exec) continue;
      const v = clone(this[f.name]);
      out[f.name] = f.type === "float" && typeof v === "number" ? new PyFloat(v) : v;
    }
    return out;
  }

  /** Unknown keys are ignored; a 0.1.6 default category list is upgraded (config.from_dict). */
  static fromDict(d) {
    if (d && (sameList(d.categories, WEB_CATEGORIES_016) || sameList(d.extra_categories, EXTRA_CATEGORIES_016))) {
      d = { ...d };
      if (sameList(d.categories, WEB_CATEGORIES_016)) d.categories = [...WEB_CATEGORIES];
      if (sameList(d.extra_categories, EXTRA_CATEGORIES_016)) d.extra_categories = [...EXTRA_CATEGORIES];
    }
    return new Config(d);
  }

  wants(kind) {
    const w = kindsSet(this.kinds || "all");
    return w === null || w.has(kind);
  }

  layer(name) {
    const w = kindsSet(this.patterns || "");
    return w === null || w.has(name);
  }
}
