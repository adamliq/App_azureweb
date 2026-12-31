// hifi.py: High-fidelity Threat IPs (DESIGN.md 30; design 4.2-4.5 with review R15-R17).
//
// An address is High fidelity when at least hifi_min_families (2) of three independent evidence
// families are strong: listed (an attributed CISA ip hit or a high/medium ja4 hit, with the
// strength recomputed over those categories; or threat intelligence through
// allowlist.intelReasons), telemetry (one of the address's own anomalies has an outcome confirmed
// by host telemetry) and web (non-claim attack signals at the high tier, at least
// hifi_web_min_signals kinds, verdict likely malicious, and one anomaly likely malicious on its web
// evidence alone: webScore). The AI state is never a family. A view
// and an export: nothing here changes a score, a verdict or a campaign. Pure functions of the
// report, byte for byte with Python (generated/hifi_vectors.json).

import { intelReasons, suppressedRow, csvCell, keyOf, cmpKey } from "./allowlist.js";
import { parseOne, netContains } from "./target.js";
import { NetClassifier } from "./net.js";
import { matcherOfIds, strengthOf } from "./cisa.js";
import { RULES as R, tierSignals } from "./classify.js";
import { heuristicRisk, verdictOf, DEFAULT_CAMPAIGN_MIN_KEYS } from "./analyst.js";
import { cmpStr, cpSlice } from "./pystr.js";
import { reprFloat } from "./pyfmt.js";

export const HIFI_VERSION = 1;
export const FAMILIES = ["listed", "telemetry", "web"];
export const FAMILY_NAME = { listed: "External listing", telemetry: "Post-compromise telemetry", web: "Web attack evidence" };
export const WEB_EXCLUDED = new Set(["cisa_ioc", "threat_intel_ip", "agent_ua", "scanner_ua", "stage_progression"]);
export const INTEL_TEXT = { threat_list: "static threat list", threat_intel_ip: "threat-intel signal (WEB-031)",
  threat_list_prev: "threat list of an earlier apply", splunk_ip_intel: "Splunk ip_intel",
  splunk_threat_activity: "ES threat activity", splunk_context: "Splunk context" };
export const CSV_HEADER = ["ip", "families", "family_count", "reasons", "verdict", "attack_tier", "max_risk",
  "requests", "first_seen", "last_seen", "campaigns", "allowlist", "ai_state", "ai_signals", "blocklist"];
export const LOOKUP_HEADER = ["ip", "webprint_hifi", "webprint_families", "webprint_family_count",
  "webprint_reason", "webprint_verdict", "webprint_attack_tier", "webprint_max_risk", "webprint_first_seen",
  "webprint_last_seen", "webprint_run", "webprint_generated"];
export const LOOKUP_NAME = "webprint_hifi_ips.csv";
export const FORMATS = ["csv", "txt", "lookup"];
export const CELL_MAX = 512;
export const CAVEATS = ["High fidelity combines independent evidence families; it is a prioritisation, not proof of compromise.",
  "The AI state is shown for information and is never a selection criterion.",
  "If your threat intelligence re-ingests CISA advisories, the listing family counts them once."];
const CTRL = /[\x00-\x1f\x7f]/g;
const ID = /^[A-Za-z0-9_.:-]{1,64}$/;
const ZERO = { 4: 0, 6: 0 };
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isNum = (v) => typeof v === "number";

function cfgv(cfg, k, dflt) {
  if (cfg === null || cfg === undefined) return dflt;
  const v = cfg instanceof Map ? cfg.get(k) : cfg[k];
  return v === undefined ? dflt : v;
}

const ident = (x) => { const s = String(x); return ID.test(s) ? s : "-"; };

// --- families ----------------------------------------------------------------------------------

function cisaListed(row) {
  const cx = row.cisa;
  if (!isObj(cx) || cx.authorized) return null;
  const m = matcherOfIds(cx.ids || []);
  if (m === null) return null;
  const best = new Map();
  for (const x of cx.ids || []) {
    const ind = m.ind.get(x.split("@")[0]);
    if (!ind) continue;
    const cat = ind.category;
    const conf = ({ high: 0, medium: 1, low: 2 })[(ind.confidence || {}).web] ?? 2;
    if (cat === "ip") {
      if (!cx.attributed || cx.shared_egress) continue;
    } else if (cat === "ja4") {
      if (conf > 1) continue;
    } else continue;
    if (!best.has(cat) || conf < best.get(cat)) best.set(cat, conf);
  }
  if (!best.size) return null;
  const cats = [...best].sort((a, b) => cmpStr(a[0], b[0]) || a[1] - b[1]);
  return [strengthOf(cats, ""), cats.map(([c]) => c)];
}

function claimCats(row) {
  const cx = row.cisa;
  if (!isObj(cx)) return [];
  return Object.keys(cx.categories || {}).filter((c) => c !== "ip" && c !== "ja4").sort(cmpStr);
}

// campaign fields whose factors come from host telemetry or campaign success (hifi._CAMPAIGN_EXCLUDED)
const CAMPAIGN_EXCLUDED = new Set(["kill_chain", "full_chain", "full_chain_inferred", "success"]);

/** hifi.web_score (review F2): one anomaly's heuristic risk over its web evidence only */
export function webScore(a, cfg = null) {
  const x = {};
  for (const [k, v] of Object.entries(a)) if (!["cisa", "campaign", "signals", "matched_patterns"].includes(k)) x[k] = v;
  x.signals = (a.signals || []).filter((sg) => isObj(sg) && !WEB_EXCLUDED.has(sg.kind) && typeof sg.severity === "number");
  x.matched_patterns = (a.matched_patterns || []).filter((m) => isObj(m) && m.id !== "cisa_artex_ioc");
  const camp = a.campaign;
  if (isObj(camp) && Object.keys(camp).length) {
    x.campaign = {};
    for (const [k, v] of Object.entries(camp)) if (!CAMPAIGN_EXCLUDED.has(k)) x.campaign[k] = v;
  }
  return heuristicRisk(x, null, Math.trunc(cfgv(cfg, "campaign_min_keys", DEFAULT_CAMPAIGN_MIN_KEYS)));
}

/** hifi.families: {family: reason line} of one row's strong families, plus _notes */
export function families(row, anoms, ctxIps, tiCls, cfg = null, prevTi = null) {
  const out = {};
  const notes = [];
  const ip = row.ip;
  const lst = cisaListed(row);
  const intel = intelReasons(ip, row, anoms, ctxIps, tiCls, prevTi);
  const parts = [];
  if (lst !== null && lst[0] === "strong") {
    parts.push("CISA indicator, strong, attributed to the connecting address; categories " + lst[1].join(", "));
  }
  if (intel.length) parts.push("threat intelligence: " + intel.map((k) => INTEL_TEXT[k]).join(", "));
  if (parts.length) out.listed = "External listing: " + parts.join("; ");
  const claim = claimCats(row);
  if (claim.length) notes.push("CISA hits in client-written categories (" + claim.join(", ") + "): attack evidence, not counted as a listing");
  const conf = anoms.filter((a) => isObj(a.outcome) && a.outcome.level === "confirmed");
  if (conf.length) {
    const cids = [...new Set(conf.filter((a) => isObj(a.campaign) && a.campaign.id).map((a) => ident(a.campaign.id)))].sort(cmpStr);
    out.telemetry = "Post-compromise telemetry: outcome confirmed by host telemetry on "
      + `${conf.length} session${conf.length !== 1 ? "s" : ""}` + (cids.length ? ` (campaign ${cids.join(", ")})` : "");
  } else if (row.full_chain_observed) {
    notes.push("Kill chain observed on a campaign of this address: context only, the address's own sessions have no host-confirmed outcome");
  }
  const sigs = [];
  for (const a of anoms) for (const sg of a.signals || []) if (isObj(sg) && !WEB_EXCLUDED.has(sg.kind)) sigs.push(sg);
  const kinds = [...new Set(sigs.filter((sg) => R.attack_signals.includes(sg.kind) && !R.claim_attack_signals.includes(sg.kind))
    .map((sg) => sg.kind))].sort(cmpStr);
  const need = Math.trunc(cfgv(cfg, "hifi_web_min_signals", 2));
  if (row.verdict === "likely_malicious" && tierSignals(sigs, null) === "high" && kinds.length >= need
      && anoms.some((a) => verdictOf(webScore(a, cfg)) === "likely_malicious")) {
    const shown = kinds.slice(0, 5).map(ident).join(", ") + (kinds.length > 5 ? ", ..." : "");
    out.web = `Web attack evidence: likely malicious, attack tier high; ${kinds.length} non-claim attack signals (${shown})`;
  }
  out._notes = notes;
  return out;
}

// --- block-list eligibility --------------------------------------------------------------------

const bnet = (r) => ({ v: r.v, n: BigInt(r.n), p: r.p });
const NON_GLOBAL = ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/32", "100.64.0.0/10", "10.0.0.0/8",
  "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fe80::/10", "ff00::/8", "::/128", "fc00::/7"]
  .map((t) => bnet(parseOne(t, ZERO, true)));

function nets(cidrs) {
  const out = [];
  for (const c of cidrs || []) {
    const r = parseOne(String(c), ZERO, true);
    if (!r.code) out.push(bnet(r));
  }
  return out;
}

/** hifi.blocklist_reason: "yes", or why the address stays off the plain block list (R17) */
export function blocklistReason(row, cfg = null) {
  const ip = row.ip;
  if (typeof ip !== "string") return "not_single";
  const r = parseOne(ip, ZERO);
  if (r.code || r.p !== (r.v === 4 ? 32 : 128)) return "not_single";
  const a = bnet(r);
  if (NON_GLOBAL.some((n) => netContains(n, a))) return "non_global";
  for (const k of ["trusted_proxies", "allow_cidrs", "afd_backend"]) {
    if (nets(cfgv(cfg, k, [])).some((n) => netContains(n, a))) return "trusted";
  }
  if (isObj(row.allowlist)) return "allowlisted";
  if (isObj(row.cisa) && row.cisa.shared_egress) return "shared_egress";
  const rx = isObj(row.classify) ? row.classify.react : null;
  if (isObj(rx) && ((rx.missing || []).includes("multi_client") || (rx.missing || []).includes("shared_identity"))) return "multi_client";
  return "yes";
}

// --- evaluation --------------------------------------------------------------------------------

function byIpOf(report) {
  const out = new Map();
  for (const a of report.anomalies || []) {
    const e = a.entity;
    if (a.kind === "ip" && typeof e === "string" && e.startsWith("ip:")) {
      const k = e.slice(3).split("|")[0];
      if (!out.has(k)) out.set(k, []);
      out.get(k).push(a);
    }
  }
  return out;
}

function aiInfo(row) {
  const cl = isObj(row.classify) ? row.classify : {};
  const rx = isObj(cl.react) ? cl.react : {};
  const fired = rx.fired || {};
  const sig = [["think", "T"], ["rephrase", "P"], ["follow", "F"]].filter(([k]) => fired[k]).map(([, x]) => x).join("+");
  return { state: cl.ai || "unconfirmed", signals: sig };
}

function tiOf(threatIps) {
  if (!threatIps || !threatIps.length) return null;
  try { return new NetClassifier([...threatIps]); } catch { return null; }
}

const NULL_KEY = { v: 9, n: 0, p: 0 };
function sortCmp(x, y) {
  const a = x.k, b = y.k;
  return (a.sup - b.sup) || (a.nf - b.nf) || (a.mr[0] - b.mr[0]) || (a.mr[1] - b.mr[1]) || (a.rq - b.rq)
    || cmpKey(a.key, b.key);
}

/** hifi.evaluate: {version, rows, near, considered, truncated, caveats} */
export function evaluate(report, threatIps = null, cfg = null, { allowlisted = "hide" } = {}) {
  const ips = isObj(report.ips) ? report.ips : {};
  const rows = ips.rows || [];
  const tiCls = tiOf(threatIps);
  const ctx = report.context;
  const ctxIps = isObj(ctx) && isObj(ctx.ips) ? ctx.ips : {};
  let prev = null;
  if (threatIps === null || threatIps === undefined) {
    prev = new Set(rows.filter((r) => isObj(r.allowlist) && (r.allowlist.conflict || []).includes("threat_intel")).map((r) => r.ip));
  }
  const byIp = byIpOf(report);
  const need = Math.trunc(cfgv(cfg, "hifi_min_families", 2));
  const out = [];
  let near = 0;
  for (const r of rows) {
    const ip = r.ip;
    const fams = families(r, byIp.get(ip) || [], ctxIps, tiCls, cfg, prev);
    const notes = fams._notes;
    const got = FAMILIES.filter((f) => Object.hasOwn(fams, f));
    const sup = suppressedRow(r);
    if (sup && allowlisted !== "show") continue;
    if (got.length === 1) near++;
    if (got.length < need) continue;
    const al = r.allowlist;
    const mr = r.max_risk;
    const row = { ip, families: got, reasons: got.map((f) => fams[f]), notes, verdict: r.verdict ?? null,
      attack_tier: isObj(r.classify) ? (r.classify.attack_tier_max ?? null) : null,
      max_risk: mr ?? null, requests: r.requests ?? null, first_seen: r.first_seen ?? null, last_seen: r.last_seen ?? null,
      campaigns: [...(r.campaigns || [])],
      allowlist: isObj(al) ? { net: al.net ?? null, conflict: [...(al.conflict || [])] } : null,
      ai: aiInfo(r), blocklist: blocklistReason(r, cfg) };
    out.push({ row, k: { sup: sup ? 1 : 0, nf: -got.length, mr: isNum(mr) ? [0, -mr] : [1, 0], rq: -(r.requests || 0),
      key: keyOf(ip) || NULL_KEY } });
  }
  out.sort(sortCmp);
  const kept = ips.rows_kept, total = ips.rows_total;
  const trunc = Number.isInteger(kept) && Number.isInteger(total) && kept < total;
  const cav = [...CAVEATS];
  if (trunc) cav.push(`Only the ${kept} listed addresses of ${total} were evaluated.`);
  return { version: HIFI_VERSION, rows: out.map((x) => x.row), near, considered: rows.length, truncated: trunc, caveats: cav };
}

/** hifi.families_of: {families, reasons, notes, listed} of one address */
export function familiesOf(report, ip, threatIps = null, cfg = null) {
  const rows = (isObj(report.ips) ? report.ips.rows : null) || [];
  const row = rows.find((r) => r.ip === ip);
  if (row === undefined) return { families: [], reasons: {}, notes: [], listed: false };
  const ctx = report.context;
  const ctxIps = isObj(ctx) && isObj(ctx.ips) ? ctx.ips : {};
  const fams = families(row, byIpOf(report).get(ip) || [], ctxIps, tiOf(threatIps), cfg);
  const got = FAMILIES.filter((f) => Object.hasOwn(fams, f));
  return { families: got, reasons: Object.fromEntries(got.map((f) => [f, fams[f]])), notes: fams._notes, listed: true };
}

// --- exports -----------------------------------------------------------------------------------

const cell = (v) => csvCell(cpSlice((v === null || v === undefined ? "" : String(v)).replace(CTRL, ""), 0, CELL_MAX));

const pad = (x) => String(x).padStart(2, "0");
function iso(t) {
  if (!isNum(t)) return "";
  const d = new Date(Math.floor(t) * 1000);
  return `${String(d.getUTCFullYear()).padStart(4, "0")}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}Z`;
}
const epoch = (t) => (isNum(t) ? String(Math.floor(t)) : "");
function num(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (isNum(v)) return Number.isInteger(v) ? String(v) : reprFloat(v);
  return String(v);
}
const line = (cells) => cells.map(cell).join(",") + "\r\n";

/** hifi.export: the text of one export ("csv", "txt" or "lookup"); meta {run, window_end} */
export function exportHifi(rows, fmt, meta = null) {
  meta = meta || {};
  if (fmt === "csv") {
    const out = [line(CSV_HEADER)];
    for (const r of rows) {
      const ai = r.ai || {};
      out.push(line([r.ip, r.families.join(" "), r.families.length, r.reasons.join(" | "), r.verdict || "",
        r.attack_tier || "", num(r.max_risk), num(r.requests), iso(r.first_seen), iso(r.last_seen),
        (r.campaigns || []).map(ident).join(" "), isObj(r.allowlist) ? (r.allowlist.net || "") : "",
        ai.state ?? "", ai.signals ?? "", r.blocklist || ""]));
    }
    return out.join("");
  }
  if (fmt === "txt") {
    const ok = [];
    for (const r of rows) {
      if (r.blocklist !== "yes") continue;
      const p = parseOne(r.ip, ZERO);
      if (!p.code) ok.push([keyOf(r.ip), p.text.split("/")[0]]);
    }
    ok.sort((a, b) => cmpKey(a[0], b[0]) || cmpStr(a[1], b[1]));
    return ok.map(([, a]) => a + "\n").join("");
  }
  if (fmt === "lookup") {
    const out = [line(LOOKUP_HEADER)];
    const run = ident(meta.run || "");
    const gen = meta.window_end || "";
    for (const r of rows) {
      out.push(line([r.ip, 1, r.families.join(" "), r.families.length, r.reasons.join(" | "), r.verdict || "",
        r.attack_tier || "", num(r.max_risk), epoch(r.first_seen), epoch(r.last_seen), run, gen]));
    }
    return out.join("");
  }
  throw new Error(`unknown format '${fmt}' (one of ${FORMATS.join(", ")})`);
}

/** hifi.file_name */
export function fileName(fmt, run = "") {
  if (fmt === "lookup") return LOOKUP_NAME;
  const stem = run ? ident(run) : "webprint";
  return `${stem}.hifi_ips.${fmt === "csv" ? "csv" : "txt"}`;
}
