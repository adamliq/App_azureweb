// The ARTEX marks view model (design 0.1.7 sections 6.5, 7.5, 7.6 and 14) over `report.artex`:
// the Workers view (worker IDs, decoded loot names, self-naming tokens, generic prefixes),
// filtered by campaign or address, one address's marks for Investigate, and the `worker:` /
// `name:` pivots. Marks are leads, never attribution, and absence is never evidence: every
// answer carries the report's caveats. Pure and deterministic, so the engine worker and the
// page's ReportModel answer the same. A report from before 0.1.7 has no `artex` block: every
// function answers `available: false`.

import { EXCLUDED_IDS } from "../../engine/kql.js";

const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const arr = (v) => (Array.isArray(v) ? v : []);
const CONF_RANK = { strong: 3, lead: 2, medium: 2, low: 1 };
export const SESSIONS_MAX = 200;

/** The report's artex block, or null (an older report). */
export const artexBlock = (r) => (isObj(r?.artex) && Number.isInteger(r.artex.version) ? r.artex : null);

// The pivots (design 14): `worker:i314` (an ID of the worker grammar, the excluded IDs refused)
// and `name:<token>` (a literal of the token grammar, or a class such as artx_<hex8>). Anything
// else is not a mark query; a malformed one gets a message.
const WORKER_RE = /^i[0-9]{2,7}$/;
const NAME_RE = /^[a-z0-9][a-z0-9_<>-]{1,63}$/;
export const MARK_PREFIXES = ["worker:", "name:"];

/** Is the text a mark query (its prefix), valid or not? */
export const isMarkQuery = (text) => {
  const t = String(text ?? "").trim().toLowerCase();
  return MARK_PREFIXES.some((p) => t.startsWith(p));
};

/** {ok, kind: "worker" | "name", value, message}; message only when not ok. */
export function parseMarkQuery(text) {
  const t = String(text ?? "").trim().toLowerCase();
  if (t.startsWith("worker:")) {
    const v = t.slice(7).trim();
    if (!WORKER_RE.test(v)) return { ok: false, kind: "worker", value: null, message: "A worker ID is i followed by 2 to 7 digits, for example worker:i314." };
    if (EXCLUDED_IDS.includes(v)) return { ok: false, kind: "worker", value: null, message: `${v} is a common size or CPU name (i16, i32, i386, ...), never read as a worker ID.` };
    return { ok: true, kind: "worker", value: v, message: "" };
  }
  if (t.startsWith("name:")) {
    const v = t.slice(5).trim();
    if (!NAME_RE.test(v)) return { ok: false, kind: "name", value: null, message: "A name token is 2 to 64 lower-case letters, digits, _ or -, for example name:artx_<hex8> or a literal of it." };
    return { ok: true, kind: "name", value: v, message: "" };
  }
  return { ok: false, kind: null, value: null, message: "Not a worker: or name: query." };
}

const inList = (v, xs) => arr(xs).includes(v);
// The authorised-tester rule for the IP allow-list (design 0.1.7 7.3): an item the allow-list
// marked (`allowlisted`, every address allow-listed) moves to "authorised testing" like a
// cisa_authorized one, with the authorised note instead of the pentest note, and leaves the counts.
export const AUTHORIZED_NOTE = "matches an authorised tester entry; check it is your test";
const isAl = (x) => x.allowlisted === true && !x.authorized;
const asAuth = (x) => ({ ...x, authorized: "allowlist", note: AUTHORIZED_NOTE });
/** {workers, workersAuth, tokens, namesAuth, benign} of the block with allow-listed items moved */
function split(a) {
  const names = isObj(a.names) ? a.names : {};
  const w = arr(a.workers).filter(isObj), t = arr(names.tokens).filter(isObj), b = arr(names.benign).filter(isObj);
  return {
    workers: w.filter((x) => !isAl(x)),
    workersAuth: [...arr(a.workers_authorized).filter(isObj), ...w.filter(isAl).map(asAuth)],
    tokens: t.filter((x) => !isAl(x)),
    namesAuth: [...arr(names.authorized).filter(isObj), ...t.filter(isAl).map(asAuth), ...b.filter(isAl).map(asAuth)],
    benign: b.filter((x) => !isAl(x)),
    generic: arr(a.generic).filter(isObj).filter((x) => !isAl(x)),
  };
}
const byConf = (a, b) => (CONF_RANK[b.conf] || 0) - (CONF_RANK[a.conf] || 0) || (b.score ?? b.count ?? 0) - (a.score ?? a.count ?? 0)
  || cmpStr(String(a.id ?? a.class ?? a.prefix ?? ""), String(b.id ?? b.class ?? b.prefix ?? ""));

/** The campaigns with marks: [{id, workers, strong, names, generic, conf, ips}] from campaigns[].artex
 * (counts) and the campaign's member addresses. */
export function artexCampaigns(r) {
  const out = [];
  const n = (v) => (Array.isArray(v) ? v.length : Number(v) || 0);
  for (const c of arr(r?.campaigns)) {
    if (!isObj(c) || typeof c.id !== "string" || !isObj(c.artex)) continue;
    const a = c.artex;
    out.push({ id: c.id, workers: n(a.workers), strong: Number(a.strong) || 0, names: n(a.names), generic: n(a.generic),
      conf: a.conf || null, ips: arr(c.ips).filter((x) => typeof x === "string") });
  }
  return out.sort((x, y) => cmpStr(x.id, y.id));
}

/**
 * The Workers view ({campaign, ip}): {available, workers, authorizedWorkers, loot, names,
 * authorizedNames, benign, generic, layout, sources, gaps, caveats, suppressed, counts,
 * campaigns, ips, filter}. With a campaign, the entries the campaign's artex roll-up names (its
 * worker IDs and name classes, or entries listing the campaign); with an address, the entries
 * that list it.
 */
export function artexView(r, { campaign = null, ip = null } = {}) {
  const a = artexBlock(r);
  if (!a) return { available: false };
  const camps = artexCampaigns(r);
  const camp = campaign ? camps.find((c) => c.id === campaign) || null : null;
  const member = (x) => !!camp && arr(x.ips).some((i) => camp.ips.includes(i));
  const okW = (w) => (!ip || inList(ip, w.ips)) && (!campaign || inList(campaign, w.campaigns) || member(w));
  const okN = (t) => (!ip || inList(ip, t.ips)) && (!campaign || inList(campaign, t.campaigns) || member(t));
  const okG = (g) => (!ip || inList(ip, g.ips)) && !campaign;
  const names = isObj(a.names) ? a.names : {};
  const sp = split(a);
  const workers = sp.workers.filter(okW).sort(byConf);
  const tokens = sp.tokens.filter(okN).sort(byConf);
  const shownIds = new Set(workers.map((w) => w.id));
  const loot = arr(a.loot).filter(isObj).filter((l) => (!ip && !campaign) || shownIds.has(l.id));
  const ips = new Set();
  for (const x of [...workers, ...tokens]) for (const i of arr(x.ips)) if (typeof i === "string") ips.add(i);
  return {
    available: true, version: a.version,
    filter: { campaign: campaign || null, ip: ip || null, campaignKnown: !campaign || !!camp || workers.length + tokens.length > 0 },
    workers, authorizedWorkers: sp.workersAuth.filter(okW),
    loot, names: tokens, authorizedNames: sp.namesAuth.filter(okN), benign: sp.benign.filter(okN),
    generic: sp.generic.filter(okG), layout: arr(a.layout).filter(isObj).filter((l) => (!ip && !campaign) || shownIds.has(l.id)),
    sources: isObj(a.sources) ? a.sources : {}, gaps: arr(a.gaps), caveats: arr(a.caveats), nameCaveat: names.caveat || null,
    suppressed: isObj(a.suppressed) ? a.suppressed : {}, truncated: Number(a.truncated) || 0,
    counts: { workers: workers.length, strong: workers.filter((w) => w.conf === "strong").length, lead: workers.filter((w) => w.conf !== "strong").length,
      names: tokens.length, namesStrong: tokens.filter((t) => t.conf === "strong").length, generic: sp.generic.filter(okG).length,
      authorized: sp.workersAuth.length + sp.namesAuth.length },
    campaigns: camps, ips: [...ips].sort(cmpStr),
  };
}

/** One address's marks and traffic features (Investigate's IP card): {available, workers, names,
 * generic, authorized, byIp, row, traffic, cisa}; traffic also without the artex block */
export function ipArtex(r, { ip = "" } = {}) {
  const a = artexBlock(r);
  const v = String(ip || "").trim();
  const trow = arr(r?.ips?.rows).find((x) => x && x.ip === v) || null;
  const traffic = trow && isObj(trow.traffic) ? trow.traffic : null;
  if (!a) return { available: false, traffic };
  const names = isObj(a.names) ? a.names : {};
  const byIp = isObj(names.by_ip) ? names.by_ip[v] || null : null;
  const row = trow;
  const sp = split(a);
  const workers = sp.workers.filter((w) => inList(v, w.ips)).sort(byConf);
  const tokens = sp.tokens.filter((t) => inList(v, t.ips)).sort(byConf);
  const auth = [...sp.workersAuth, ...sp.namesAuth].filter((x) => inList(v, x.ips));
  return { available: true, ip: v, workers, names: tokens, authorized: auth,
    generic: sp.generic.filter((g) => inList(v, g.ips)),
    byIp, row: row && isObj(row.artex) ? row.artex : null, traffic, cisa: row && isObj(row.cisa) ? row.cisa : null, caveats: arr(a.caveats) };
}

/** Sessions of a set of addresses from the report's detail rows (the rest of what they did). */
function sessionsOf(r, ips) {
  const want = new Set(ips);
  const seen = new Map();
  const add = (x, anomaly) => {
    if (!x || typeof x.entity !== "string" || typeof x.session_id !== "string") return;
    if (!x.entity.startsWith("ip:")) return;
    const a = x.entity.slice(3).split("|", 1)[0];
    if (!want.has(a)) return;
    const prev = seen.get(x.session_id);
    const risk = anomaly && isObj(x.analysis) && typeof x.analysis.risk_score === "number" ? x.analysis.risk_score : prev?.risk ?? null;
    seen.set(x.session_id, { sid: x.session_id, ip: a, start: typeof x.start === "number" ? x.start : prev?.start ?? null,
      requests: typeof x.requests === "number" ? x.requests : prev?.requests ?? null, risk, anomaly: anomaly || !!prev?.anomaly,
      verdict: anomaly ? x.analysis?.verdict || null : prev?.verdict || null });
  };
  for (const x of arr(r?.results)) add(x, false);
  for (const x of arr(r?.anomalies)) add(x, true);
  const all = [...seen.values()].sort((x, y) => (y.risk ?? -1) - (x.risk ?? -1) || (x.start ?? 0) - (y.start ?? 0) || cmpStr(x.sid, y.sid));
  return { total: all.length, rows: all.slice(0, SESSIONS_MAX) };
}

/**
 * A `worker:` / `name:` pivot ({query}): {ok, message, kind, value, found, workers, names,
 * ips: [{ip, verdict, risk, requests, sessions}], sessions, campaigns, sources, notes}. The
 * sessions are every session of the addresses with the mark, not only the requests that
 * carried it: most of an agent's requests carry no name.
 */
export function artexLookup(r, { query = "" } = {}) {
  const q = parseMarkQuery(query);
  if (!q.ok) return { ok: false, message: q.message, kind: q.kind };
  const a = artexBlock(r);
  if (!a) return { ok: true, available: false, kind: q.kind, value: q.value, found: false };
  const names = isObj(a.names) ? a.names : {};
  let workers = [], tokens = [];
  if (q.kind === "worker") {
    workers = [...arr(a.workers), ...arr(a.workers_authorized)].filter(isObj).filter((w) => w.id === q.value);
  } else {
    tokens = [...arr(names.tokens), ...arr(names.authorized), ...arr(names.benign)].filter(isObj)
      .filter((t) => String(t.class).toLowerCase() === q.value || arr(t.literals).some((l) => String(l).toLowerCase() === q.value));
  }
  const hits = [...workers, ...tokens];
  const ips = new Set(), sources = new Set(), campaigns = new Set();
  for (const x of hits) {
    for (const i of arr(x.ips)) if (typeof i === "string") ips.add(i);
    for (const s of arr(x.sources)) if (typeof s === "string") sources.add(s);
    for (const c of arr(x.campaigns)) if (typeof c === "string") campaigns.add(c);
  }
  for (const c of arr(r?.campaigns)) {
    if (!isObj(c) || !isObj(c.artex)) continue;
    const cips = arr(c.ips);
    if (hits.some((x) => arr(x.ips).some((i) => cips.includes(i)))) campaigns.add(c.id);
  }
  const rows = new Map(arr(r?.ips?.rows).filter((x) => x && typeof x.ip === "string").map((x) => [x.ip, x]));
  const ipList = [...ips].sort(cmpStr).map((ip) => {
    const x = rows.get(ip) || null;
    return { ip, listed: !!x, verdict: x?.verdict || null, risk: typeof x?.max_risk === "number" ? x.max_risk : null,
      requests: x?.requests ?? null, sessions: x?.sessions ?? null, allowlisted: !!x?.allowlist, pivot: isObj(names.by_ip) ? names.by_ip[ip]?.note || null : null };
  });
  const sess = sessionsOf(r, [...ips]);
  const notes = [];
  if (q.kind === "name") notes.push("Most of an agent's requests carry no name: the sessions below are everything these addresses did in the run.");
  if (hits.some((x) => x.authorized || x.allowlisted)) notes.push("An authorised tester entry matches: check that this is your own test.");
  return { ok: true, available: true, kind: q.kind, value: q.value, found: hits.length > 0, workers, names: tokens,
    ips: ipList, sessions: sess.rows, sessionsTotal: sess.total, campaigns: [...campaigns].sort(cmpStr), sources: [...sources].sort(cmpStr),
    caveats: arr(a.caveats), notes };
}

/** The Overview card's counts: {available, workers, strong, lead, names, generic, authorized, inRun} */
export function artexOverview(r) {
  const a = artexBlock(r);
  if (!a) return { available: false };
  const v = artexView(r);
  const inRun = Object.entries(v.sources).filter(([k, s]) => k !== "web" && s === "in_run").map(([k]) => k);
  const web = isObj(v.sources.web) ? Object.keys(v.sources.web).filter((k) => v.sources.web[k] > 0) : [];
  const classes = v.names.map((t) => t.class).slice(0, 12);
  return { available: true, ...v.counts, classes, inRun: [...web.map((k) => `web:${k}`), ...inRun], caveats: v.caveats, gaps: v.gaps };
}
