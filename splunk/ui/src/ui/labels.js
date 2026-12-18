// Labels for everything the views name: signal kinds, patterns, kill-chain stages, sources,
// anomaly types and verdicts. The lists come from the Python engine (tables.gen.json, written by
// tools/ui_tables.mjs); this file adds the plain-English labels. test/ui.test.mjs checks that every
// kind, pattern and stage the engine knows has a label here.
import T from "./tables.gen.json" with { type: "json" };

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
  waf_then_success: "WAF block then success", threat_intel_ip: "Threat-intel IP", agentic_tempo: "AI-agent tempo",
  adaptive_mutation: "Adaptive mutation", stage_progression: "Attack-stage progression", aspnet_probe: "ASP.NET / IIS probe",
  agent_ua: "AI-agent user agent",
};

export const STAGE_LABEL = {
  recon: "Recon", probe: "Probe", credential_attack: "Credential attack", exploit: "Exploit", foothold: "Foothold",
  privilege: "Privilege", credential_access: "Credential access", cloud_recon: "Cloud recon", post: "Post-exploit",
};

export const SOURCE_LABEL = {
  afd: "Front Door access", waf: "Front Door WAF", apim: "API Management", app: "App Service HTTP",
  mde_proc: "Defender process events", kv: "Key Vault audit", aad_audit: "Entra audit", aad_signin: "Entra sign-ins",
  graph: "Microsoft Graph activity",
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
};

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

export function humanize(s) {
  const t = String(s ?? "").replace(/_/g, " ");
  return t ? t[0].toUpperCase() + t.slice(1) : "";
}
export const sigLabel = (k) => SIGNAL_LABEL[k] || humanize(k);
export const stageLabel = (k) => STAGE_LABEL[k] || humanize(k);
export const sourceLabel = (k) => SOURCE_LABEL[k] || k;
export const patternLabel = (id) => patternInfo(id).name;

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
/** The message of a 22.2 error code; min: {4, 6} the smallest prefix allowed (search or target). */
export function targetError(code, min = null) {
  if (code === "too_broad" && min) return `Range too broad: at least /${min[4]} for IPv4 and /${min[6]} for IPv6.`;
  return TARGET_LABELS.errors[code] || `Invalid input (${code}).`;
}

// Threat IPs (splunk/DESIGN.md 23.10)
export const BASELINE_LABEL = { returning: "Returning", new_in_known_net: "New in a known network", new: "New" };
export const BASELINE_SHORT = { returning: "returning", new_in_known_net: "new (known net)", new: "new" };
export const BASELINE_NOTE = {
  returning: "The baseline holds sessions of this address",
  new_in_known_net: "The address is new, but its /24 (or /64) is in the baseline",
  new: "Neither the address nor its /24 (or /64) is in the baseline",
};
export const AGGR_LABEL = { spray: "Spray", focused: "Focused" };
export const AGGR_NOTE = "Spray: at least 50 distinct paths and either at least 10 paths per minute of active time or at least 3 distinct hosts. Focused: everything else.";
export const WAF_LABEL = { block: "Blocked", detect: "Block rule in detection mode", challenge: "Challenged", log: "Logged", allow: "Allowed" };
export const ASSET_KIND_LABEL = { host: "host", api: "API", app: "site", origin: "origin", device: "device" };
export const RES_TYPE_LABEL = { frontdoor: "Front Door", waf: "WAF policy", apim: "API Management", appservice: "App Service" };
export const IP_FILTERS = [["all", "All"], ["anomalous", "Anomalous"], ["malicious", "Likely malicious"], ["new", "New"],
  ["sab", "Blocked then succeeded"], ["direct", "Direct to origin"]];
