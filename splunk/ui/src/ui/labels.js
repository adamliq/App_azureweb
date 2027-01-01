// Labels for everything the views name: signal kinds, patterns, kill-chain stages, sources,
// anomaly types and verdicts. The lists come from the Python engine (tables.gen.json, written by
// tools/ui_tables.mjs); this file adds the plain-English labels. test/ui.test.mjs checks that every
// kind, pattern and stage the engine knows has a label here.
import T from "./tables.gen.json" with { type: "json" };
import CR from "../engine/generated/classify_rules.json" with { type: "json" };

export const TABLES = T;

export const SIGNAL_LABEL = {
  new_client: "New client", novel_route: "Novel route", novel_host: "Novel host", novel_api_operation: "Novel API operation",
  novel_method: "Novel HTTP method", novel_ua_family: "Novel user-agent family", novel_ja4: "Novel TLS fingerprint (JA4)",
  novel_network: "Novel network", novel_country: "Novel country", unusual_hour: "Unusual hour",
  rare_route: "Rare route", rare_ua: "Rare user agent", rare_ja4: "Rare TLS fingerprint (JA4)",
  machine_speed_crawl: "Machine-speed crawl", request_flood: "Request flood", periodic_beacon: "Periodic beacon",
  failure_burst: "Failure burst", volume_spike: "Volume spike", path_enumeration: "Path enumeration",
  sensitive_route_probe: "Sensitive route probe", host_sweep: "Host sweep", waf_attack: "WAF attack match",
  waf_bypass_success: "WAF bypass success", waf_rule_family_spread: "WAF rule-family spread", bot_manager: "WAF Bot Manager",
  credential_stuffing: "Credential stuffing", api_key_guessing: "API key guessing", token_abuse: "Token abuse",
  quota_exhaustion: "Quota exhaustion", ip_churn_key: "API key used from many IPs", id_enumeration: "Object-id enumeration",
  large_response: "Large response", large_upload: "Large upload", backend_errors: "Backend errors",
  scanner_ua: "Scanner user agent", scripted_client: "Scripted client", client_switch: "Client switch",
  xff_mismatch: "X-Forwarded-For mismatch", sni_mismatch: "SNI / Host mismatch", origin_bypass: "Origin bypass",
  unusual_method: "Unusual method", tls_downgrade: "TLS downgrade", cache_bust: "Cache busting",
  payload_pattern: "Attack payload in URL", distributed_scan: "Distributed scan", distributed_stuffing: "Distributed stuffing",
  waf_then_success: "WAF block then success", threat_intel_ip: "Threat-intel IP", agentic_tempo: "Machine-speed tempo",
  adaptive_mutation: "Adaptive mutation", stage_progression: "Attack-stage progression", aspnet_probe: "ASP.NET / IIS probe",
  agent_ua: "Agent-framework UA (claim)", cisa_ioc: "CISA ARTEX indicator",
};

// CISA categories the client writes into request text (engine/cisa.js CLAIM_CATEGORIES): a hit on
// them alone is attack evidence, not attribution of who or what generated the traffic.
export const CISA_CLAIM_CATEGORIES = ["ua", "string", "tool"];
export const CISA_CLAIM_NOTE = "client-written; not attribution";
/** True when every category of a cisa object is client-written. */
export const cisaClaimOnly = (c) => {
  const ks = Object.keys(c?.categories || {});
  return ks.length > 0 && ks.every((k) => CISA_CLAIM_CATEGORIES.includes(k));
};

export const STAGE_LABEL = {
  recon: "Recon", probe: "Probe", credential_attack: "Credential attack", exploit: "Exploit", foothold: "Foothold",
  privilege: "Privilege", credential_access: "Credential access", cloud_recon: "Cloud recon", post: "Post-exploit",
};

// Kill-chain stage basis and attack outcome (DESIGN.md 13.14): web stages are attempts or are
// inferred from status codes; only a joined backend source corroborates a stage.
export const BASIS_LABEL = { attempt: "attempt", inferred: "status-inferred", corroborated: "corroborated" };
export const BASIS_NOTE = {
  attempt: "attack requests seen in the web logs; nothing says they worked",
  inferred: "inferred from web responses (2xx, 5xx, WAF-through): not proof of exploitation",
  corroborated: "seen in a backend source (Defender, Key Vault, Entra, Graph) joined to the campaign",
};
export const OUTCOME_LABEL = { attempted: "Attempted", indicated: "Indicated (status-inferred)", confirmed: "Confirmed (host telemetry)" };
export const AXIS_LABEL = { attack: "attack", execution: "execution" };
export const AXIS_NOTE = "Execution factor: describes how the traffic was run (tempo, adaptation), not whether it is malicious. It still counts towards the score in this release.";
export const EXEC_NOTE = "How the traffic was run (rates, timing, concurrency, reactions to failures). Descriptive only: these values change no score, verdict or ranking.";
/** Execution metric labels (classification C.1-C.6), in display order */
export const EXEC_METRICS = [
  ["r60_max", "Peak req/min"], ["r900_max", "Peak req/15 min"], ["bursts", "Bursts"], ["gap_cv", "Gap CV"],
  ["conc_max", "Max in flight"], ["disc_rate", "New routes/min"], ["params_n", "Parameters"],
  ["rca_classes", "Failure kinds reacted to"], ["rca_dep_max", "Reaction dependence"],
  ["recover_classes", "Failure kinds recovered"], ["post_limit", "After first limit"],
  ["known_route_share", "Known routes"], ["targeting", "Targeting"],
];
// Execution labels and unknown reasons (DESIGN.md 13.14 D); labels are per session
export const EXEC_LABEL = {
  interactive: "Interactive (human-like)", scripted: "Scripted automation", adaptive: "Adaptive automation",
  ai_suspected: "AI assistance suspected", ai_confirmed: "AI tooling recorded", mixed: "Mixed", unknown: "Unknown",
};
export const EXEC_SHORT = { interactive: "interactive", scripted: "scripted", adaptive: "adaptive", ai_suspected: "AI suspected",
  ai_confirmed: "AI tooling", mixed: "mixed", unknown: "unknown" };
export const AI_SHORT = { unconfirmed: "unconfirmed", suspected: "suspected", confirmed: "tooling recorded" };
export const CAMPAIGN_EXEC_NOTE = "A summary of the member sessions' labels (labels are per session); it changes no score, verdict or campaign.";
export const IP_EXEC_NOTE = "Labels are per session; this address's sessions can carry different labels.";
export const AI_LABEL = { unconfirmed: "AI involvement unconfirmed", suspected: "AI assistance suspected", confirmed: "AI tooling recorded (host telemetry)" };
export const UNKNOWN_REASON_LABEL = {
  insufficient_requests: "too few requests", status_unknown: "most responses have no status",
  insufficient_telemetry: "telemetry too incomplete", conflicting: "conflicting indicators",
  older_aggregate: "aggregate from an older engine", no_label: "no label reached low confidence",
};
export const TIER_LABEL = { high: "High", medium: "Medium", low: "Low", none: "None" };
export const ATTACK_BASIS_LABEL = { analyst: "basis: the triage verdict (the heuristic triage, or Claude when it ran)", signals: "basis: the session's attack signals (not triaged)" };
/** The tooltip of an attack cell {tier, basis, outcome} */
export function attackTitle(a) {
  if (!a) return "not classified in this report";
  const o = a.outcome ? `; outcome: ${OUTCOME_LABEL[a.outcome] || a.outcome}` : "; no attack outcome";
  return `Attack confidence ${a.tier} (${ATTACK_BASIS_LABEL[a.basis] || "basis unknown"})${o}. A WAF match, 403, 500 or 2xx is an indication, not proof of exploitation.`;
}
// Telemetry inputs of the completeness tc (xmetrics.TC_INPUTS)
export const TC_INPUT_LABEL = { ms_ts: "millisecond timestamps", status: "response status", latency: "latency",
  referer: "referer", waf: "WAF verdicts", bot_manager: "Bot Manager verdicts", ja4: "JA4 fingerprint", baseline: "baseline" };
export const tcInputLabel = (k) => TC_INPUT_LABEL[k] || humanize(k);
// Client claims (classification.execution.claims): kind and value as text, never the raw ids
export const CLAIM_KIND_LABEL = { agent_ua: "agent-framework user agent", ua_family: "user agent", payload_text: "payload text",
  cisa_ua: "CISA user-agent indicator", cisa_string: "CISA string indicator", cisa_tool: "CISA tool-name indicator",
  cisa_clause: "CISA keyword clause" };
const CLAIM_VALUE_LABEL = { traversal: "path traversal", sqli: "SQL injection", xss: "cross-site scripting", jndi: "JNDI lookup",
  cmd: "command injection", ssrf: "server-side request forgery", headlesschrome: "HeadlessChrome", headless: "headless browser" };
/** "user agent: HeadlessChrome, python-requests; payload text: command injection, SQL injection" */
export function claimsText(claims) {
  const by = new Map();
  for (const x of claims || []) {
    const k = CLAIM_KIND_LABEL[x.kind] || humanize(x.kind).toLowerCase();
    if (!by.has(k)) by.set(k, []);
    // a CISA category claim's value is the category itself: the kind says it
    if (!(x.kind.startsWith("cisa_") && x.kind !== "cisa_clause")) by.get(k).push(CLAIM_VALUE_LABEL[x.value] || String(x.value));
  }
  return [...by].map(([k, vs]) => (vs.length ? `${k}: ${vs.join(", ")}` : k)).join("; ");
}
// ips.rows[].classify.accounts_targeted: API keys and users on the address's own requests, not the accounts a
// credential attack aimed at (failed sign-ins name no account in these logs), so 0 is shown as a dash
export const ACCOUNTS_NOTE = "API keys and signed-in users seen on this address's requests. The accounts a credential attack aimed at (failed sign-ins) are not in these logs, so none seen is not zero accounts targeted.";
/** "3 API keys or users seen", "64+ API keys or users seen", or "" when none was seen */
export function accountsText(c) {
  if (!c?.accounts_targeted) return "";
  return `${c.accounts_targeted}${c.accounts_capped ? "+" : ""} API keys or users seen`;
}
export const CLAIMS_NOTE = "Client claims (not attribution evidence): user agents, referers and payload text are written by the client.";
export const CLASSIFY_NOTE = "Two separate assessments: attack confidence (is it malicious?) and execution (how was it run?). Neither changes the other, the score or the verdict. Labels are per session.";
/** "scripted · high" from a label list and primary */
export function execCell(ex) {
  if (!ex) return "";
  const p = ex.primary || ex.p;
  const lab = (ex.labels || []).find((l) => l.label === p);
  const conf = lab ? lab.confidence : (ex.l || []).find((x) => x.startsWith(`${p}:`))?.split(":")[1];
  let c = conf ? ({ l: "low", m: "medium", h: "high" }[conf] || conf) : "";
  // a low from the reaction signals alone is marked as on every other surface
  if (c && p === "ai_suspected" && ex.react?.effect === "behaviour_only") c = `${c}, ${BEHAVIOUR_ONLY}`;
  return `${EXEC_SHORT[p] || p}${c ? ` · ${c}` : ""}`;
}
/** An address or campaign mix {primary, exec: {label: sessions}, sessions}: the primary with its share,
 * then the largest other labels; unknown is always shown when any session is unknown (never hidden).
 * "adaptive 1/100 · unknown 99" */
export function execMixCell(c, max = 2) {
  if (!c) return "";
  const exec = c.exec || {};
  const p = c.primary || c.p;
  const n = c.sessions ?? Object.values(exec).reduce((a, b) => a + b, 0);
  const keys = Object.keys(exec);
  const rest = keys.filter((k) => k !== p && exec[k] > 0)
    .sort((a, b) => exec[b] - exec[a] || keys.indexOf(a) - keys.indexOf(b));
  let shown = rest.slice(0, max);
  if (rest.includes("unknown") && !shown.includes("unknown")) shown = [...shown.slice(0, max - 1), "unknown"];
  const more = rest.length - shown.length;
  return [`${EXEC_SHORT[p] || p} ${exec[p] || 0}/${n}`, ...shown.map((k) => `${EXEC_SHORT[k] || k} ${exec[k]}`)].join(" \u00b7 ")
    + (more > 0 ? ` +${more}` : "");
}
export const TC_CAP_NOTE = { low: "telemetry too sparse: execution findings capped at low", medium: "partial telemetry: execution findings capped at medium" };
/** "FULL CHAIN (observed)", "FULL CHAIN (web-inferred)", or "FULL CHAIN" for a report without the basis */
export function fullChainLabel(kc, short = false) {
  const head = short ? "FULL" : "FULL CHAIN";
  if (kc?.full_chain_observed) return `${head} (observed)`;
  if (kc?.full_chain_inferred) return `${head} (web-inferred)`;
  return head;
}
export const FULL_CHAIN_NOTE = {
  observed: "Every stage is present and a host foothold was joined from Defender: the chain is observed.",
  inferred: "Every stage is present, but the step from web exploitation to the host rests on web responses (status codes): the chain is inferred from web responses.",
};

export const SOURCE_LABEL = {
  afd: "Front Door access", waf: "Front Door WAF", apim: "API Management", app: "App Service HTTP",
  mde_proc: "Defender process events", kv: "Key Vault audit", aad_audit: "Entra audit", aad_signin: "Entra sign-ins",
  graph: "Microsoft Graph activity",
  agw: "Application Gateway access (AGWAccessLogs)", agwf: "Application Gateway firewall (ApplicationGatewayFirewallLog)", aks_audit: "AKS audit (marks only)", dns: "DNS queries (marks only)",
};

// what each source adds (Overview coverage badges; README section "Sources")
export const SOURCE_NOTE = {
  afd: "every request through Front Door: the backbone of sessions",
  waf: "WAF verdicts and rule names joined to requests",
  apim: "API operations, subscriptions and key errors",
  app: "requests that reached App Service, including ones that went around Front Door",
  mde_proc: "web-server child processes (web shells): the foothold stage",
  kv: "secret reads: the credential-access stage",
  aad_audit: "credential and role changes: the privilege stage",
  aad_signin: "password spraying against Entra ID",
  graph: "directory enumeration: the cloud-recon stage",
  agw: "every request through Application Gateway (AGWAccessLogs or ApplicationGatewayAccessLog); whole-second timestamps",
  agwf: "Application Gateway WAF matches (AGWFirewallLogs or ApplicationGatewayFirewallLog) joined by transaction id; in Detection mode a match is not a block",
  aks_audit: "AKS kube-audit object names: read for ARTEX marks only (worker IDs, self-naming), never for the kill chain",
  dns: "DNS query names (DNS security policy, Azure Firewall DNS proxy): read for ARTEX marks only",
};
/** Application Gateway source formats (design 0.1.7 section 14): both table shapes are read */
export const AGW_FORMAT = { agw: "AGWAccessLogs / ApplicationGatewayAccessLog", agwf: "AGWFirewallLogs / ApplicationGatewayFirewallLog" };
/** The marks-only sources (design 0.1.7 7.4, R41) and the documented gap */
export const MARKS_ONLY = ["aks_audit", "dns"];
export const SMB_GAP = "SMB share names: not readable from the supported sources (gap)";

export const TYPE_LABEL = { OUTLIER: "Outlier", CLUSTER: "Cluster", PATTERN: "Pattern", CAMPAIGN: "Campaign" };
export const TYPES = ["OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN"];
export const VERDICTS = ["likely_malicious", "suspicious", "benign"];
export const VERDICT_LABEL = { likely_malicious: "Likely malicious", suspicious: "Suspicious", benign: "Benign" };
/** The keys of a campaign signature (what its sessions share). */
export const SIG_KEY = { H: "Host", J: "TLS fingerprint (JA4)", M: "Request motif", P: "Pattern", T: "Timing", U: "User agent", N: "Network", K: "API key", O: "Origin", R: "Routes", S: "Status mix" };
export const KIND_LABEL = { ip: "Client IP", net: "Network (/24 or /64)", key: "API key", origin: "Origin", "ip+ua": "IP + user agent", user: "User" };

const LIB = new Map(T.library.map((p) => [p.id, p]));
export const library = () => T.library;
export const patternInfo = (id) => LIB.get(id) || { id, name: humanize(id), family: "custom", mitre: [], catalogue: [], note: "" };
/** Short names for table cells where the library name is long (the full name stays in the
 * pattern library and tooltips). */
export const PATTERN_SHORT = { agentic_attack: "Adaptive automated attack" };

export function humanize(s) {
  const t = String(s ?? "").replace(/_/g, " ");
  return t ? t[0].toUpperCase() + t.slice(1) : "";
}
export const sigLabel = (k) => SIGNAL_LABEL[k] || humanize(k);
export const stageLabel = (k) => STAGE_LABEL[k] || humanize(k);
export const sourceLabel = (k) => SOURCE_LABEL[k] || k;
export const patternLabel = (id) => PATTERN_SHORT[id] || patternInfo(id).name;

// Targeted runs (splunk/DESIGN.md 22.6, 22.8): what report.target.not_evaluated and .partial name,
// and the messages for the 22.2 error codes of the search box and the "Analyse one IP" field.
export const TARGET_LABELS = {
  not_evaluated: {
    cluster: "clusters", emerging: "emerging archetypes", vanished: "vanished archetypes", drift: "drift",
    archetype_status: "archetype status", learn: "learning",
  },
  partial: {
    campaign: "campaigns (baseline and target only)", motifs: "shared motifs", batch_popularity: "popularity (rare UA and route)",
    related: "related sessions", waf_then_success: "WAF-then-success", distributed: "distributed marks",
    origin_join: "App Service joins behind Front Door",
    ips_population: "Threat IPs totals (the targeted addresses only)",
  },
  // a run without a baseline (22.12): what report.target.without_baseline names
  without_baseline: {
    outlier: "outlier score (OUTLIER)", seen_before: "seen before (Threat IPs baseline)",
    novelty: "new client / novel route, host, method", rarity: "rare UA and route",
    origin_bypass: "Front Door origin bypass", motif_novelty: "novel motifs",
    extras_novelty: "novel Entra / Defender / Key Vault behaviour",
    learned_prototypes: "learned pattern prototypes (declared ones used)", archetype: "archetype",
    campaign_history: "campaign history (campaigns from this run only)",
    completeness_baseline: "completeness: baseline input missing",
  },
  errors: {
    empty: "Enter an IP address, a CIDR range or an entity id (ip:, net:, key:, user:, origin:).",
    too_long: "Too long: an address or range has at most 49 characters.",
    chars: "Only digits, the letters a-f, '.', ':' and one '/' are allowed in an address.",
    address: "Not a valid IPv4 or IPv6 address (IPv4 is four numbers 0-255 without leading zeros).",
    prefix: "Bad prefix length: use /0-32 for IPv4 and /0-128 for IPv6.",
    too_broad: "Range too broad.",
    too_many: "At most 16 addresses or ranges.",
    mapped: "An IPv4-mapped IPv6 address (::ffff:a.b.c.d): enter the IPv4 address itself.",
  },
};
export const targetNotEvaluated = (k) => TARGET_LABELS.not_evaluated[k] || humanize(k);
export const targetPartial = (k) => TARGET_LABELS.partial[k] || humanize(k);
export const targetWithoutBaseline = (k) => TARGET_LABELS.without_baseline[k] || humanize(k);
/** The message of a 22.2 error code; min: {4, 6} the smallest prefix allowed (search or target). */
export function targetError(code, min = null) {
  if (code === "too_broad" && min) return `Range too broad: at least /${min[4]} for IPv4 and /${min[6]} for IPv6.`;
  return TARGET_LABELS.errors[code] || `Invalid input (${code}).`;
}

// Threat IPs (splunk/DESIGN.md 23.10)
export const BASELINE_LABEL = { returning: "Returning", new_in_known_net: "New in a known network", new: "New" };
export const BASELINE_SHORT = { returning: "returning", new_in_known_net: "new (known net)", new: "new" };
/** A row baseline of null: a targeted run without a baseline (splunk/DESIGN.md 22.12) */
export const BASELINE_NOT_COMPARED = "not compared";
export const BASELINE_NOT_COMPARED_NOTE = "No baseline was used, so whether this address was seen before is unknown";
export const BASELINE_NOTE = {
  returning: "The baseline holds sessions of this address",
  new_in_known_net: "The address is new, but its /24 (or /64) is in the baseline",
  new: "Neither the address nor its /24 (or /64) is in the baseline",
};
export const AGGR_LABEL = { spray: "Spray", focused: "Focused" };
export const AGGR_NOTE = "Spray: at least 50 distinct paths and either at least 10 paths per minute of active time or at least 3 distinct hosts. Focused: everything else.";
export const WAF_LABEL = { block: "Blocked", detect: "Block rule in detection mode", challenge: "Challenged", log: "Logged", allow: "Allowed" };
export const ASSET_KIND_LABEL = { host: "host", api: "API", app: "site", origin: "origin", device: "device" };
export const RES_TYPE_LABEL = { frontdoor: "Front Door", waf: "WAF policy", apim: "API Management", appservice: "App Service", appgateway: "Application Gateway" };
export const IP_FILTERS = [["all", "All"], ["anomalous", "Anomalous"], ["malicious", "Likely malicious"], ["new", "New"],
  ["sab", "2xx/3xx after a block"], ["direct", "Direct to origin"], ["cisa", "CISA IOC"], ["hifi", "High fidelity"],
  ["ua_rotation", "UA rotation"], ["artex", "ARTEX marks"]];

// High-fidelity Threat IPs and the per-IP AI fidelity (DESIGN.md 30, splunk/DESIGN.md 28). The
// family names are the engine's (engine/hifi.js FAMILY_NAME); the chips carry the short word.
export const HIFI_FAMILY_SHORT = { listed: "listed", telemetry: "telemetry", web: "web" };
export const HIFI_NOTE = "High fidelity: at least two independent strong evidence families (external listing, post-compromise telemetry, web attack evidence). A prioritisation, not proof of compromise; the AI state is never a criterion.";
export const HIFI_EXPORTS = [["csv", "CSV", "Every qualifying address with its families and reasons (CSV)"],
  ["txt", "IP list (.txt)", "One address per line, block-list ready: allow-listed, shared, private and trusted addresses are left out"],
  ["lookup", "Splunk lookup (.csv)", "webprint_hifi_ips.csv for Settings > Lookups > Lookup table files; the app writes nothing to Splunk"]];
export const BLOCKLIST_LABEL = { yes: "on the IP list", not_single: "not a single address", non_global: "not a public address",
  trusted: "a trusted proxy, allow-listed range or Front Door back end", allowlisted: "allow-listed", shared_egress: "shared egress (CISA)",
  multi_client: "several clients share it (NAT, proxy)" };
/** Reaction to failures (design 2.5): the three sub-signals */
export const REACT_SUB_LABEL = { think: "Pause after failures", rephrase: "Rephrased after a WAF block", follow: "Followed an error",
  payload: "Varied payload structure" };
/** The reaction family's payload slot (design 0.1.7 5.3, D10): P or S fills it */
export const PAYLOAD_SLOT = "payload adapts: varied structure (S) in place of rephrasing after blocks (P)";
export const REACT_SUB_NOTE = {
  think: "LLM-like pause band (1\u201310 s) after WAF blocks and errors, against fast reactions to successes. People pause longer and less regularly; scripts react in under a second.",
  rephrase: "After a WAF block, the next attack attempt is rewritten in its character shape, not only re-encoded, repeated or replayed.",
  follow: "After a request-shape error (400, 405, 411, 412, 415, 422), the next request on the route keeps its parameters and adds one to three new names. The response text is never logged, so this approximates \u201ctried the parameter the error named\u201d.",
  payload: "Attack payloads of many structures (token classes), mostly structured text, focused on one or two routes, with new structures right after error responses. Counted before redaction, numbers only. It fills the payload slot in place of a rephrase after blocks; a template, fuzz or sweep contradicts it. Never proof.",
};
export const REACT_STATE_WORD = { fired: "fired", not_fired: "not fired", band: "not fired", contra: "contradicted", missing: "missing" };
export const REACT_NOTE = "observed client behaviour; not proof of AI involvement";
/** An ai_suspected at low from the reaction signals alone (no external corroborator) */
export const BEHAVIOUR_ONLY = "behaviour only";
/** "AI assistance suspected (low, behaviour only)" | "AI assistance suspected (medium)" | "AI involvement unconfirmed" */
export function aiStateText(ai, conf = null, behaviourOnly = false) {
  const c = conf && behaviourOnly && !String(conf).includes(BEHAVIOUR_ONLY) ? `${conf}, ${BEHAVIOUR_ONLY}` : conf;
  return `${AI_LABEL[ai] || ai}${c ? ` (${c})` : ""}`;
}
export const AIFID_TOOLING_LINE = "AI tooling recorded needs host telemetry (Defender) joined to the campaign.";
export const AIFID_TOOLING_JOINED = "Host process telemetry is joined for this campaign and recorded no AI tooling.";
/** The AI corroborators' texts, from the engine's rule table (classify_rules.CORROBORATOR) */
export const CORR_LABEL = Object.freeze({ ...CR.corroborator });
/** A text shown as a sentence on its own: first letter upper-case */
export const sentence = (t) => { const s = String(t ?? ""); return s ? s[0].toUpperCase() + s.slice(1) : ""; };
export const REACT_CONTRA_TEXT = { script: "reactions under 1 s: a script's pace", fixed: "a fixed sleep between requests (low variation)",
  human: "long, irregular pauses: a person's pace", backoff: "exponential backoff: a retry library",
  replay: "the same payloads replayed across routes: a payload list", mining: "many new parameter names after successes: parameter mining",
  interactive: "the session's timing is interactive (human-like)" };
const REACT_POOL = { block: "WAF blocks or 403s", error: "404s and other request errors", both: "failures" };
const rnum = (v, d = 2) => (typeof v === "number" && Number.isFinite(v) ? String(Math.round(v * 10 ** d) / 10 ** d) : "n/a");
const rpct = (v) => (typeof v === "number" && Number.isFinite(v) ? `${Math.round(v * 100)}%` : "n/a");
const rcnt = (v) => (typeof v === "number" && Number.isFinite(v) ? v.toLocaleString("en-US") : "0");
/** The median pause over all reactions: exact while every reaction was sampled (32), else the
 * histogram bin it falls in, so it agrees with the 1-10 s share beside it (engine/aifid.js) */
function reactMedian(x) {
  const lo = x.median_lo_s ?? null, hi = x.median_hi_s ?? null;
  if ((x.n || 0) <= 32 || lo === null) return `${rnum(x.median_s)} s`;
  return hi === null ? `over ${rnum(lo)} s` : `${rnum(lo)}\u2013${rnum(hi)} s`;
}
/** One session's reaction block (classification.execution.react) as three evidence lines:
 * [{id, label, state, word, text}]. Counts, seconds and shares only (no value of a request). */
export function reactLines(rx, missingText = null) {
  if (!rx || typeof rx !== "object") return [];
  const out = [];
  for (const id of ["think", "rephrase", "follow"]) {
    const x = rx[id];
    if (!x || typeof x !== "object") continue;
    const st = x.state || "missing";
    let text;
    if (st === "contra") text = REACT_CONTRA_TEXT[x.reason] || "contradicted";
    else if (st === "missing") text = (x.missing || []).map((c) => (missingText ? missingText(c, rx) : c)).join("; ") || "not measured";
    else if (id === "think") {
      text = `Median pause ${reactMedian(x)} (${rcnt(x.n)} ${REACT_POOL[x.pool] || "failures"}; ${rpct(x.llm_share)} in 1\u201310 s; CV ${rnum(x.cv, 3)})`
        + (x.ok_n ? `; under 1 s: ${rpct(x.ok_fast_share)} of ${rcnt(x.ok_n)} reactions to successes, ${rpct(x.fail_fast_share)} after failures` : "")
        + (st === "band" ? (x.reason === "pauses_after_successes" ? "; but also after successes" : "; too few successes to compare") : "");
    } else if (id === "rephrase") {
      text = x.basis === "waf_rule_shift" ? `The WAF rule changed within the rule group on ${rcnt(x.rule_shift)} of ${rcnt(x.after_block)} blocked retries`
        : `Rephrased ${rcnt(x.rephrased)} of ${rcnt(x.after_block)} blocked attempts on ${rcnt(x.routes)} routes (${rcnt(x.reencoded)} re-encodings, ${rcnt(x.replayed)} replays)`;
    } else {
      text = `Added a new parameter after ${rcnt(x.follows)} of ${rcnt(x.revisited)} revisited request-shape errors (${rcnt(x.shape_errors)} errors)`;
    }
    out.push({ id, label: REACT_SUB_LABEL[id], state: st, word: REACT_STATE_WORD[st] || st, text });
  }
  // S, varied payload structure (design 0.1.7 5.3): its own states (fired, band, missing, or a
  // contra: template, random, sweep); it fills the payload slot where P did not fire
  const pv = rx.payload;
  if (pv && typeof pv === "object") {
    const st0 = pv.state || "missing";
    const contra = PV_CONTRA_TEXT[st0];
    const st = contra ? "contra" : st0;
    let text;
    if (contra) text = contra;
    else if (st === "missing") text = (pv.missing || []).map((c) => (missingText ? missingText(c, rx, "payload") : c)).join("; ") || (pv.reason === "older_aggregate" ? "aggregate from an older engine" : "not measured");
    else if (st === "band") text = PV_BAND_TEXT[pv.reason] || PV_BAND_TEXT.low_variety;
    else text = `${rcnt(pv.distinct)} shapes over ${rcnt(pv.n)} attack requests; ${rpct(pv.struct_share)} of values 2-5 bits per character; ${rcnt(pv.react)} new shapes right after error responses`;
    out.push({ id: "payload", label: REACT_SUB_LABEL.payload, state: st, word: REACT_STATE_WORD[st] || st, text: pv.slot && st === "fired" ? `${text} (fills the payload slot)` : text });
  }
  return out;
}
export const PV_CONTRA_TEXT = { template: "attack payloads follow one template: a payload list", random: "high-entropy values of near-constant randomness: fuzz strings",
  sweep: "the same payloads across many routes: a scanner sweep" };
export const PV_BAND_TEXT = { low_variety: "attack payloads varied little", unstructured: "attack payloads were not mostly structured text (2-5 bits per character)",
  unfocused: "attack payloads spread over many route families", no_reaction: "new payload shapes did not follow error responses" };
/** The Threat IPs "AI fidelity" cell of an address row: {text, title, rank} or null (no react block) */
export function aiFidelityCell(row, conf = null) {
  const cl = row?.classify;
  if (!cl || typeof cl !== "object" || !cl.react || typeof cl.react !== "object") return null;
  const rx = cl.react;
  const ai = cl.ai || "unconfirmed";
  const fired = ["think", "rephrase", "follow"].filter((k) => (rx.fired?.[k] || 0) > 0);
  const n = fired.length;
  const word = { unconfirmed: "unconfirmed", suspected: "suspected", confirmed: "tooling recorded" }[ai] || ai;
  const rank = ({ unconfirmed: 0, suspected: 1, confirmed: 2 }[ai] ?? 0) * 10 + n;
  const contra = Object.entries(rx.contra || {}).filter(([, v]) => v > 0).map(([k]) => k);
  const parts = [aiStateText(ai, conf)];
  if (!rx.sessions) parts.push("reaction to failures: no session assessed");
  else {
    parts.push(`reaction to failures in ${rx.sessions} assessed session(s): ${n ? fired.map((k) => REACT_SUB_LABEL[k].toLowerCase()).join(", ") : "no signal fired"}`);
    if (contra.length) parts.push(`contradicted: ${contra.join(", ")}`);
    if (rx.missing?.length) parts.push(`missing: ${rx.missing.join(", ")}`);
  }
  parts.push(REACT_NOTE);
  if (ai !== "unconfirmed") return { text: `${word}${conf ? ` \u00b7 ${conf}` : ""}`, title: parts.join("; "), rank };
  if (!rx.sessions) return { text: "\u2013", title: parts.join("; "), rank: -1 };
  return { text: `${word} \u00b7 ${n}/3 signals`, title: parts.join("; "), rank };
}

// CISA rule indicators (splunk/DESIGN.md 24, design 11.5-11.7). The badge reads strength first
// (strong red, medium amber, weak grey), then how the address relates to a listed IP: "@" when
// the connecting peer itself is listed (attributed), "shared" when the listed address is a shared
// egress (a cloud or VPN exit many tenants use), dashed when only a forwarded-for claim names it
// (claimed: the client may have written it), struck through when the config authorizes it.
export const CISA_STRENGTH_LABEL = { strong: "Strong", medium: "Medium", weak: "Weak" };
export const CISA_STRENGTH_NOTE = {
  strong: "a high-confidence indicator, a strong rule clause, or medium-confidence hits in two or more categories",
  medium: "a medium-confidence indicator or a medium rule clause: corroborate with the session's behaviour",
  weak: "only low-confidence indicators (common strings, shared egress addresses): context, not evidence",
};
export const CISA_ROLE_LABEL = { attributed: "attributed", shared: "shared egress", claimed: "claimed only", "": "" };
export const CISA_ROLE_NOTE = {
  attributed: "the connecting address itself is on the rule's IP list",
  shared: "a listed address that is a shared egress (cloud or VPN exit): many tenants use it",
  claimed: "only a forwarded-for header names a listed address; the client may have written it",
};
export const CISA_CATEGORY_LABEL = {
  account: "account", banner: "console banner", cmdline: "command line", commit: "git commit", domain: "domain",
  favicon: "favicon hash", file: "file name", hash: "file hash", header: "header name", ip: "IP address", ja4: "JA4",
  query: "query string", repo: "repository", string: "string", token: "token", tool: "tool name", ua: "user agent",
};
export const cisaCategory = (k) => CISA_CATEGORY_LABEL[k] || humanize(k);
/** The Anomalies and Threat IPs CISA filter: any hit, by strength, or by the address's role. */
export const CISA_FILTERS = [["any", "Any"], ["strong", "Strong"], ["medium", "Medium"], ["weak", "Weak"],
  ["attributed", "Attributed"], ["shared_egress", "Shared egress"], ["claimed", "Claimed"]];
export const CISA_STATUS_NOTE = {
  on: "The rule tables were evaluated on every record of this run.",
  off: "CISA rule matching was off for this run (cisa_rules is empty or --no-cisa).",
};

// ------------------------------------------------------------------ Splunk context (design 11.4)
/** Why a context source is unavailable or stopped: one fixed sentence each (never Splunk text). */
export const CTX_REASON = {
  disabled: "Turned off in Settings > Splunk context.",
  no_es: "Splunk Enterprise Security is not installed or not visible to your role.",
  no_macro: "The ES notable macro was not found; notables are read from index=notable without their workflow status.",
  no_lookup: "The ES threat intel lookup ip_intel was not found or not readable.",
  not_shared: "ip_intel is shared with its own app only; ask your Splunk admin to export it.",
  no_index: "The index is not readable with your role, or does not exist.",
  no_access: "Your Splunk role may not run this search.",
  empty: "The lookup is empty for your role.",
  too_large: "The lookup has too many single-address rows to read in one search.",
  timeout: "The search did not finish within 120 s; the run went on without it.",
  interrupted: "The search stopped (the tab slept or Splunk dropped the job); press Retry.",
  session_expired: "Your Splunk session expired; log in again and reload this page.",
  not_splunk: "Splunk context needs the app running inside Splunk Web.",
  error: "The search failed.",
};
/** The partial reasons of report.context sources (6.5, fixed order). */
export const CTX_PARTIAL = {
  failed: "some address chunks failed twice: their cells show \u201clookup failed\u201d",
  truncated: "some addresses hit the row cap and were cut: they show \u201clookup failed\u201d, never 0",
  warnings: "Splunk returned warnings (a peer may be down): counts may be low",
  lookback_clamped: "your role or retention starts later than the look-back",
  too_broad_effect: "some threat intel ranges matched too many addresses and were not used for scoring",
  guard_truncated: "too many addresses near the ranges to check them: no range was used for scoring",
  lookup_filter_ignored: "the lookup's filter could not be applied by the union read",
  read_truncated: "Splunk returned fewer lookup rows than the lookup holds",
  noterm: "notables are not indexed by address here, so one slower search was used",
};
export const CTX_SOURCE_LABEL = { ti: "ip_intel", notables: "notables", risk: "risk", threat_activity: "threat matches" };
export const CTX_SIDE_LABEL = { src: "as source", dest: "as destination", object: "as risk object", threat: "as threat object", other: "in another field" };
export const CTX_OWNER_LABEL = { unassigned: "unassigned", assigned: "assigned", you: "assigned to you" };
export const CTX_SEEN_LABEL = { client: "client", socket: "socket", xff: "X-Forwarded-For", signin: "sign-in", audit: "audit", kv: "Key Vault", graph: "Graph", display: "lookup" };
/** The ES filter of Threat IPs (11.1): [key, label, the source that must be ok]. */
export const CTX_FILTERS = [["any", "ES: any", null], ["notables", "In notables", "notables"], ["open", "Open", "notables"],
  ["prior", "Before window", "notables"], ["gap", "Gap", "notables"], ["closed", "Closed but malicious", "notables"],
  ["ti", "TI", "ti"], ["risk", "Risk > 0", "risk"], ["near", "Near activity", "notables"]];
export const ctxReason = (k) => (Object.hasOwn(CTX_REASON, k) ? CTX_REASON[k] : k ? CTX_REASON.error : "");
export const ctxPartial = (k) => (Object.hasOwn(CTX_PARTIAL, k) ? CTX_PARTIAL[k] : "Some results may be missing.");

// Per-IP time lapse (time lapse design 1.3): the wording of the card, the drawer and the notes
const tlN = (n) => Number(n || 0).toLocaleString("en-US");
const tlAdj = (s) => (s % 86400 === 0 ? `${s / 86400}-day` : s % 3600 === 0 ? `${s / 3600}-hour` : `${s / 60}-minute`);
export const TL_TEXT = {
  title: "Time lapse",
  subtitle: (ip, step) => `Requests and sessions of ${ip} by the bucket each session started in, ${tlAdj(step)} buckets (UTC).`,
  basis: "A session counts in the bucket it started in; a session can run up to 4 hours.",
  empty: "No sessions of this address in the window.",
  invalid: "Not a valid IP address.",
  noIps: "This report has no Threat IPs block and no session of this address.",
  bucketSize: "Bucket size",
  noBaseline: "Seen before: not compared (run without a baseline).",
  lanes: "Attack tier (signals)",
  outcomeFoot: "Outcome: from flagged sessions.",
  peak: "Sessions active is the peak within each bucket at this size.",
  killchain: "Kill-chain events are campaign-level; they may involve other addresses.",
};
/** The notes of a time lapse view (ReportModel.ipTimeline), in display order. */
export function tlNotes(v) {
  const out = [TL_TEXT.basis];
  const cov = v.coverage || {};
  if (v.source === "sessions") {
    const why = cov.timeline_omitted
      ? `the cap of ${tlN(cov.points_max ?? 40000)} stored points was reached: ${tlN(cov.omitted_rows)} of ${tlN(cov.rows_total)} addresses without one`
      : v.reason === "not_listed" ? "the address is counted but not listed in Threat IPs" : "older report";
    out.push(`This report has no stored time lapse for this address (${why}). Shown from sessions: status and WAF counts are lower bounds (\u2265).`);
  }
  const s = v.sessions || { n: 0, total: 0 };
  if (cov.sessions === "anomalies") {
    const all = cov.sessions_listed ?? s.total;
    out.push(v.source === "engine"
      ? `The sessions lane shows flagged sessions only (${tlN(s.total)} of ${tlN(all)}); the bars include every session.`
      : `The sessions lane and the bars show flagged sessions only (${tlN(s.total)} of ${tlN(all)}).`);
  }
  if (s.total > s.n) out.push(`The sessions lane shows the first ${tlN(s.n)} of ${tlN(s.total)} sessions; the bars include every one.`);
  if (v.thin?.requests > 0) {
    out.push(`${tlN(v.thin.requests)} requests in sessions with fewer than 3 requests are kept by hour only and are not split by status${v.thin.shown_in_buckets ? "; they are drawn as their own series." : "; they are not drawn at this bucket size."}`);
  }
  if (cov.edges_cut > 0) out.push(`${tlN(cov.edges_cut)} ${cov.edges_cut === 1 ? "session lists only its" : "sessions list only their"} 25 busiest routes: the counts are lower bounds.`);
  if (cov.analyst_tier > 0) out.push(`For ${tlN(cov.analyst_tier)} flagged ${cov.analyst_tier === 1 ? "session" : "sessions"} without a stored signals tier, the attack tier is the triage verdict's.`);
  if (v.rebinned) out.push(TL_TEXT.peak);
  if (cov.tally_missing) out.push("The stored status split does not cover every session of this address.");
  if ((v.markers || []).some((m) => m.kind === "killchain")) out.push(TL_TEXT.killchain);
  if (v.markers_total > (v.markers || []).length) out.push(`${tlN(v.markers.length)} of ${tlN(v.markers_total)} events shown.`);
  const rs = v.resources || {};
  if (rs.source === "assets" && rs.total > rs.shown) out.push(`${tlN(rs.shown)} of ${tlN(rs.total)} Azure resources have a lane.`);
  if (rs.source === "row") out.push(`Azure resources (no times: the address is not an Assets column): ${rs.listed.join(", ")}${rs.more ? ` and ${tlN(rs.more)} more` : ""}.`);
  if (v.compared === false) out.push(TL_TEXT.noBaseline);
  return out;
}

// ---------------------------------------------------------------- 0.1.7: traffic features, ARTEX marks, KQL
// (design 0.1.7 section 14). Traffic features are descriptive; marks are leads, never attribution.
// None of these shares styling with "AI tooling recorded".
/** R29: react withheld for several clients, next to the rotation state (never a contradiction) */
export const MULTI_CLIENT_ROTATION = "Reaction signals are withheld for this session: several browsers or TLS stacks share the address (NAT, proxy). The user-agent count below can be those clients, not one client rotating.";
export const TRAFFIC_NOTE = "Descriptive only: user-agent rotation, repeated parameter names and header sets never change a score, verdict or execution label.";
export const HPP_NOTE = "repeated parameter names (common in multi-select forms; can also be HTTP parameter pollution)";
export const UA_SERIES_MISSING = { short_history: "fewer than 6 earlier buckets: spikes are not assessed yet" };
export const HEADERS_MISSING = { no_headers: "no source in this run logged request-header names (Front Door and Application Gateway do not; API Management only where its diagnostic settings list headers)",
  small_population: "too few entities to call a header set rare", older_baseline: "novelty against the baseline is not available (the baseline holds no header sets)",
  no_baseline: "no baseline: header sets are not compared with past behaviour" };
export const ARTEX_NOTE = "Lead, not attribution; absence is not evidence. ARTEX marks are client-written tokens (worker IDs, self-naming): they never change a score, verdict, tier or campaign.";
export const ARTEX_CISA_NOTE = "CISA indicators are rule-based and can raise a score; ARTEX marks beside them are leads only.";
export const ARTEX_SOURCES = "Sources: Renzon Cruz, \u201cARTEX workers leave their ID on your machines\u201d (24 Dec 2026) and \u201cARTEX leaves its name in your logs\u201d (25 Dec 2026); Wiz, \u201cInside Agentic Offensive Frameworks: Intent IDs\u201d (25 Nov 2026). The patterns are webprint\u2019s own.";
export const MARK_CONF_LABEL = { strong: "strong lead", lead: "lead", low: "low (generic)" };
export const WORKER_REASON = { task_path: "full task path", keyword: "ARTEX keyword nearby", loot: "decoded loot name", near_id: "another ID nearby", multi_host: "seen on more than one host or source",
  short_lifetime: "short lifetime", concurrent: "concurrent IDs" };
/** The strong-evidence items (stricter than the score reasons of the same key): multi_host needs the
 * two sightings within worker_multi_host_s (10 minutes by default) */
export const WORKER_EVIDENCE = { multi_host: "on more than one host or source within minutes", concurrent: "concurrent IDs", task_path: "full task path", keyword: "ARTEX keyword nearby" };
export const WORKER_MISSING = { short_run: "the run is too short to judge the lifetime" };
export const NAME_BECAUSE = { with_workers: "with worker IDs from the same source", cross_source: "in two or more source kinds", odd_prefix: "an odd prefix across sources" };
/** "web:agw" -> "Application Gateway access (web)"; "mde_proc" -> "Defender process events" */
const shortSource = (k) => String(SOURCE_LABEL[k] || k).replace(/ \([^)]*\)$/, "");
export const markSourceLabel = (k) => (String(k).startsWith("web:") ? `${shortSource(String(k).slice(4))} (web)` : shortSource(k));
export const MARK_SOURCE_STATE = { in_run: "in this run", not_in_run: "not in this run" };
export const WORKERS_EMPTY = "No worker-ID-like tokens in the ingested fields.";
export const KQL_WHATS = [["all", "Everything"], ["hifi", "High-fidelity IPs"], ["threats", "Threat IPs (attack tier medium or high)"], ["workers", "Worker IDs"], ["names", "Self-naming tokens"]];
export const KQL_TABLES = [["all", "All tables"], ["web", "Web gateways (AGW, Front Door, APIM, App Service)"], ["agw", "Application Gateway"], ["afd", "Front Door"], ["apim", "API Management"],
  ["app", "App Service"], ["host", "Defender (host)"], ["identity", "Entra audit"], ["kv", "Key Vault"], ["aks", "AKS audit"], ["dns", "DNS"], ["smb", "SMB (gap check)"]];
export const KQL_LOOKBACKS = [["run", "Run window \u00b1 1 day"], ["7d", "7 days to the run's end"], ["14d", "14 days"], ["30d", "30 days"]];
export const KQL_NOTE = "Hunting queries for Microsoft Sentinel / Log Analytics: they read data and change nothing; the analysis stays in Splunk. Only validated addresses, IDs and tokens enter a query.";
export const kqlToast = (n) => `KQL file with ${n} ${n === 1 ? "query" : "queries"}`;
