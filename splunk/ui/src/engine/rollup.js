// rollup.py: cross-session classification rollups (DESIGN.md 13.14, classification sections
// C.4, C.7, C.11, F.4 and F.5): campaigns, Threat IPs rows and the report.classify time series.
// Pure functions of the member sessions' packed classifications (classify.pack) and a few
// per-session columns; labels stay per session and nothing here changes a score, a verdict, the
// ranking or a campaign id. Comparisons, integer sums and one square root, in Python's order.
import { RULES as R, num, statement as sessionStatement, toolingConfidence, unpack } from "./classify.js";
import { pyRound } from "./pyfmt.js";
import * as RX from "./react.js";
import { cmpStr } from "./pystr.js";

export const ROLLUP_VERSION = 1;
export const ROTATE_SCAN = 1024;
export const RESUME_SCAN = 64;
export const ACCOUNTS_CAP = 64;
export const SCHED_MIN = 4;
export const SCHED_CV = 0.1;
export const POST_ORDER = ["abandon", "pass", "pause", "slow", "persist", "continue"];
export const SERIES_SCALES = [60, 900, 86400];
const SERIES_SPAN = { 60: 86400, 900: 14 * 86400 };
const CLAIM_SIGNALS = ["agent_ua", "scanner_ua", "scripted_client"];
export const TOOLING_MAX = 8;
const RANK3 = [null, "low", "medium", "high"];
const CONF_RANK = { low: 1, medium: 2, high: 3 };
const OUT_ORDER = [null, ...R.outcomes];

function rankOf(cell, label) {
  for (const x of cell.l) {
    const i = x.indexOf(":");
    if (x.slice(0, i) === label) return { l: 1, m: 2, h: 3 }[x.slice(i + 1)];
  }
  return 0;
}

const tierMax = (tiers) => R.tiers.find((t) => tiers[t]) || "none";
const outcomeMax = (a, b) => (OUT_ORDER.indexOf(a ?? null) >= OUT_ORDER.indexOf(b ?? null) ? a : b);

/** bisect_right over a sorted number array */
function bisectRight(a, x) {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (x < a[mid]) hi = mid; else lo = mid + 1;
  }
  return lo;
}

/** rollup.coordination: `ms` member objects in (start, entity) order */
export function coordination(ms, cfg) {
  const n = ms.length;
  const ents = new Set(ms.map((m) => m.entity)), nets = new Set(ms.map((m) => m.net));
  const cnt = new Map();
  for (const m of ms) if (m.seq !== null && m.seq !== undefined) cnt.set(m.seq, (cnt.get(m.seq) || 0) + 1);
  let share = null, repNets = null, rep = 0;
  if (cnt.size) {
    let modal = null;
    for (const [s, k] of cnt) {
      if (modal === null || k > cnt.get(modal) || (k === cnt.get(modal) && cmpStr(s, modal) < 0)) modal = s;
    }
    rep = cnt.get(modal);
    share = pyRound(rep / n, 3);
    repNets = new Set(ms.filter((m) => m.seq === modal).map((m) => m.net)).size;
  }
  const ev = [...ms.map((m) => [m.start, 0]), ...ms.map((m) => [m.end, 1])];
  ev.sort((x, y) => (x[0] - y[0]) || (x[1] - y[1]));
  let cur = 0, best = 0;
  for (const [, k] of ev) {
    if (k === 0) { cur++; if (cur > best) best = cur; } else cur--;
  }
  const starts = ms.map((m) => m.start);
  let rot = 0;
  const rs = Number(cfg.rotate_s);
  for (const m of ms) {
    const lim = m.lim;
    if (lim === null || lim === undefined) continue;
    let i = bisectRight(starts, lim);
    const end = Math.min(n, i + ROTATE_SCAN);
    while (i < end && starts[i] <= lim + rs) {
      const o = ms[i];
      if (o.entity !== m.entity && (o.host ?? null) === (m.host ?? null)) { rot++; break; }
      i++;
    }
  }
  return { sessions: n, entities: ents.size, networks: nets.size, seq_repeat: rep, seq_repeat_share: share,
    seq_rep_networks: repNets, sess_overlap_max: best, rotate_after_limit: rot };
}

/** rollup.tooling_of_event: the campaign.tooling entry of a joined host episode, or null */
export function toolingOfEvent(e, cx) {
  if (!cx || typeof cx !== "object" || !R.tooling_sources.includes(e.source)) return null;
  const cats = Object.keys(cx.categories || {}).filter((c) => R.tooling_high.includes(c) || R.tooling_medium.includes(c))
    .sort(cmpStr);
  if (!cats.length) return null;
  return { ids: (cx.ids || []).slice(0, 3), cats, source: e.source, host: e.device || "", ts: e.ts,
    join: e.confidence === "strong" ? "high" : "low" };
}

/** rollup.tooling_union: at most TOOLING_MAX entries by (ts, ids, source, host), no duplicates */
export function toolingUnion(cur, add) {
  const out = new Map();
  for (const t of [...(cur || []), ...(add || [])]) {
    const k = [t.ts, t.ids.join(","), t.source, t.host];
    const key = JSON.stringify(k);
    if (!out.has(key)) out.set(key, [k, t]);
  }
  const rows = [...out.values()];
  rows.sort((x, y) => (x[0][0] - y[0][0]) || cmpStr(x[0][1], y[0][1]) || cmpStr(x[0][2], y[0][2]) || cmpStr(x[0][3], y[0][3]));
  return rows.slice(0, TOOLING_MAX).map(([, t]) => ({ ...t }));
}

const lab = (label, confidence, score, because, against = [], missing = []) => ({ label, confidence, score,
  because: [...because], against: [...against], missing: [...missing], caveat: R.caveat[label] });

/** rollup._behaviour_only: a member whose ai_suspected rests on reaction signals alone */
function behaviourOnly(m) {
  const c = RX.unpack(m.rxl || 0, m.rxh || 0);
  return c !== null && c.eff === "behaviour_only";
}

/** rollup.campaign: campaigns[].classification from this run's member sessions */
export function campaign(ms, cfg, { tooling = [], killChain = null, cisa = null } = {}) {
  const n = ms.length;
  const cells = ms.map((m) => unpack(m.cls));
  const mix = Object.fromEntries(R.primaries.map((p) => [p, 0]));
  const tiers = Object.fromEntries(R.tiers.map((t) => [t, 0]));
  let outcome = null;
  for (const c of cells) {
    mix[c.p]++;
    tiers[c.a]++;
    outcome = outcomeMax(outcome, c.o);
  }
  if (killChain && typeof killChain === "object" && killChain.confirmed_by) outcome = "confirmed";
  const co = coordination(ms, cfg);
  const labels = {};
  const ad = cells.filter((c) => rankOf(c, "adaptive") >= 2).length;
  if (ad >= 2 || (ad >= 1 && (co.rotate_after_limit >= 1 || ad === n))) {
    const because = [`${ad} member session(s) with adaptive automation (at least medium)`];
    if (co.rotate_after_limit) {
      because.push(`${co.rotate_after_limit} limit event(s) followed by another member starting on the same host within ${num(cfg.rotate_s)} s`);
    }
    labels.adaptive = lab("adaptive", ad >= 3 ? "high" : "medium", ad, because);
  }
  let req = 0, reqS = 0;
  ms.forEach((m, i) => { req += m.requests; if (rankOf(cells[i], "scripted") >= 1) reqS += m.requests; });
  let pts = 0;
  const because = [];
  if (req && 2 * reqS >= req) { pts += 2; because.push(`${reqS} of ${req} requests from scripted member sessions`); }
  if (co.seq_repeat_share !== null && co.seq_repeat_share >= 0.5 && co.seq_rep_networks >= 2) {
    pts += 1;
    because.push(`${co.seq_repeat} member sessions repeat one request sequence from ${co.seq_rep_networks} networks`);
  }
  if (co.sess_overlap_max >= 4) { pts += 1; because.push(`up to ${co.sess_overlap_max} member sessions active at once`); }
  if (pts) labels.scripted = lab("scripted", RANK3[Math.min(pts, 3)], pts, because);
  const it = cells.filter((c) => rankOf(c, "interactive") >= 1).length;
  if (n && 2 * it >= n && !cells.some((c) => rankOf(c, "scripted") === 3)) {
    labels.interactive = lab("interactive", 5 * it >= 4 * n ? "medium" : "low", it, [`${it} of ${n} member sessions with human-like pacing`]);
  }
  const tl = (tooling || []).filter((t) => t.join === "high");
  const tconf = toolingConfidence(tl);
  if (tconf) {
    labels.ai_confirmed = lab("ai_confirmed", tconf, tl.length,
      tl.slice(0, R.because_max).map((t) => `${t.source} on ${t.host || "?"}: ${t.ids.join(", ")} (campaign join)`));
  }
  // a behaviour-only member (react effect behaviour_only, no external corroborator) counts
  // toward low only: medium needs two members that each have an external corroborator
  const sus = cells.filter((c) => c.ai === "s").length;
  if (sus && !labels.ai_confirmed) {
    const bo = ms.filter((m, i) => cells[i].ai === "s" && behaviourOnly(m)).length;
    const because = [`${sus} member session(s) with suspected AI assistance`];
    if (bo) because.push(`${bo} of them behaviour only (no external corroborator)`);
    labels.ai_suspected = lab("ai_suspected", sus - bo >= 2 ? "medium" : "low", sus, because);
  }
  let reason = null;
  const li = labels.interactive, ls = labels.scripted;
  if (li && ls && CONF_RANK[li.confidence] >= 2 && CONF_RANK[ls.confidence] >= 2) reason = "conflicting";
  else if (!R.behaviour.some((l) => labels[l])) reason = "no_label";
  const primary = reason === "conflicting" ? "mixed" : (R.primary_order.find((l) => labels[l]) || "unknown");
  const ai = labels.ai_confirmed ? "confirmed" : labels.ai_suspected ? "suspected" : "unconfirmed";
  const claims = [];
  for (const k of CLAIM_SIGNALS) {
    const ns = ms.filter((m) => (m.sigs || []).includes(k)).length;
    if (ns) claims.push({ kind: k, value: `${ns} session(s)`, note: R.claim_note });
  }
  if (cisa && typeof cisa === "object") {
    for (const cat of Object.keys(cisa.categories || {}).sort(cmpStr)) {
      if (R.cisa_claim_categories.includes(cat)) claims.push({ kind: "cisa_" + cat, value: cat, note: R.claim_note });
    }
  }
  const out = { version: ROLLUP_VERSION, primary,
    attack: { tier: tierMax(tiers), tiers, outcome },
    exec_mix: Object.fromEntries(Object.entries(mix).filter(([, k]) => k)),
    labels: R.labels.filter((l) => labels[l]).map((l) => labels[l]), unknown_reason: reason,
    unknown_share: n ? pyRound(mix.unknown / n, 3) : null,
    coordination: co,
    tooling: tl.map((t) => ({ ids: [...t.ids], source: t.source, host: t.host, ts: t.ts, join: t.join })),
    claims, ai };
  out.statement = statement(out);
  return out;
}

/** rollup.statement */
export function statement(c) {
  return sessionStatement(c.attack.tier, { primary: c.primary, labels: c.labels, unknown_reason: c.unknown_reason,
    tooling: c.tooling || [] });
}

/** rollup.retier */
export function retier(c, old, nw) {
  const t = c.attack.tiers;
  t[old]--;
  t[nw]++;
  c.attack.tier = tierMax(t);
  if (c.statement !== undefined) c.statement = statement(c);
}

/** rollup.address: ips.rows[].classify from the address's sessions in (start, entity) order */
export function address(ss, cfg) {
  const n = ss.length;
  const cells = ss.map((s) => unpack(s.cls));
  const mix = Object.fromEntries(R.primaries.map((p) => [p, 0]));
  const tiers = Object.fromEntries(R.tiers.map((t) => [t, 0]));
  for (const c of cells) { mix[c.p]++; tiers[c.a]++; }
  const primary = R.primary_order.find((p) => mix[p]) || (mix.mixed ? "mixed" : "unknown");
  const acc = new Set();
  let capped = false;
  for (const s of ss) {
    for (const p of s.peers || []) {
      if ((p.startsWith("key:") || p.startsWith("user:")) && !acc.has(p)) {
        if (acc.size >= ACCOUNTS_CAP) { capped = true; continue; }
        acc.add(p);
      }
    }
  }
  let best = 0, cur = 0, lo = 0;
  for (const s of ss) {
    cur += s.requests;
    while (ss[lo].start <= s.start - 86400.0) { cur -= ss[lo].requests; lo++; }
    if (cur > best) best = cur;
  }
  const rg = Number(cfg.resume_gap);
  let resumed = 0;
  for (let k = 1; k < n; k++) {
    const s = ss[k];
    for (let i = k - 1; i > Math.max(-1, k - 1 - RESUME_SCAN); i--) {
      const o = ss[i];
      if (o.end <= s.start && s.start <= o.end + rg && (
        (s.seq !== null && s.seq !== undefined && s.seq === o.seq)
        || (s.camp !== null && s.camp !== undefined && s.camp === o.camp))) { resumed++; break; }
    }
  }
  let period = null;
  if (n >= SCHED_MIN) {
    const gaps = [];
    for (let k = 1; k < n; k++) gaps.push(ss[k].start - ss[k - 1].start);
    let tot = 0.0;
    for (const g of gaps) tot += g;
    const mean = tot / gaps.length;
    if (mean > 0.0) {
      let sq = 0.0;
      for (const g of gaps) sq += (g - mean) * (g - mean);
      const cv = Math.sqrt(sq / gaps.length) / mean;
      if (cv <= SCHED_CV) {
        const srt = [...gaps].sort((a, b) => a - b);
        const m = srt.length, h = m >> 1;
        period = pyRound(m % 2 ? srt[h] : (srt[h - 1] + srt[h]) / 2, 1);
      }
    }
  }
  const pl = new Map();
  for (const s of ss) if (s.post !== null && s.post !== undefined) pl.set(s.post, (pl.get(s.post) || 0) + 1);
  let mode = null;
  const pidx = (p) => (POST_ORDER.includes(p) ? POST_ORDER.indexOf(p) : 99);
  for (const [p, k] of pl) {
    if (mode === null || k > pl.get(mode) || (k === pl.get(mode) && (pidx(p) - pidx(mode) || cmpStr(p, mode)) < 0)) mode = p;
  }
  return { version: ROLLUP_VERSION, primary,
    exec: Object.fromEntries(Object.entries(mix).filter(([, k]) => k)),
    attack_tier_max: tierMax(tiers), attack_tiers: tiers,
    unknown_sessions: mix.unknown, sessions: n,
    ai: mix.ai_confirmed ? "confirmed" : mix.ai_suspected ? "suspected" : "unconfirmed",
    accounts_targeted: acc.size, accounts_capped: capped, r24h_max: best,
    resumed, sched_period_s: period, post_limit_mode: mode, react: addressReact(ss) };
}

/** rollup.retier_address */
export function retierAddress(c, old, nw) {
  const t = c.attack_tiers;
  t[old]--;
  t[nw]++;
  c.attack_tier_max = tierMax(t);
}

// --- report.classify.series
/** rollup.series_new: Map scale -> [first bucket, Map idx -> row] */
export function seriesNew(window) {
  const S = new Map();
  if (!window) return S;
  const a = Number(window[0]), b = Number(window[1]);
  for (const s of SERIES_SCALES) {
    let lo = a;
    const span = SERIES_SPAN[s];
    if (span !== undefined && b - a > span) lo = b - span;
    S.set(s, [Math.floor(lo / s), new Map()]);
  }
  return S;
}

export function seriesAdd(S, start, requests, v, k = 1) {
  const c = unpack(v);
  const nc = R.matrix_cols.length;
  const cell = 1 + R.tiers.indexOf(c.a) * nc + R.matrix_cols.indexOf(c.p);
  const width = 1 + R.tiers.length * nc + 1;
  for (const [s, [b0, rows]] of S) {
    const b = Math.floor(start / s);
    if (b < b0) continue;
    let row = rows.get(b - b0);
    if (row === undefined) { row = new Array(width).fill(0); row[0] = b - b0; rows.set(b - b0, row); }
    row[cell] += k;
    row[width - 1] += k * requests;
  }
}

export function seriesOut(S) {
  const scales = {};
  for (const [s, [b0, rows]] of S) {
    scales[String(s)] = { t0: b0 * s, rows: [...rows.keys()].sort((x, y) => x - y).map((i) => rows.get(i)) };
  }
  return { tiers: [...R.tiers], cols: [...R.matrix_cols], scales };
}

export function seriesOf(block) {
  const S = new Map();
  for (const [k, v] of Object.entries(block.scales || {})) {
    const s = Number(k);
    S.set(s, [Math.floor(v.t0 / s), new Map(v.rows.map((r) => [r[0], [...r]]))]);
  }
  return S;
}

/** rollup.adjust: the rollups follow the anomalies whose packed classification changed in
 * analyse_all (`moves`: [anomaly, old, new]) */
export function adjust(report, moves) {
  if (!moves || !moves.length) return;
  const block = report.classify;
  const ser = block ? (block instanceof Map ? block.get("series") : block.series) : undefined;
  const S = ser && typeof ser === "object" ? seriesOf(ser) : null;
  const camps = new Map();
  for (const c of report.campaigns || []) if (c && typeof c === "object" && !camps.has(c.id)) camps.set(c.id, c);
  const ips = report.ips;
  const rows = new Map();
  if (ips && typeof ips === "object") for (const r of ips.rows || []) if (!rows.has(r.ip)) rows.set(r.ip, r);
  for (const [a, old, nw] of moves) {
    if (S !== null) {
      seriesAdd(S, a.start ?? 0.0, a.requests ?? 0, old, -1);
      seriesAdd(S, a.start ?? 0.0, a.requests ?? 0, nw, 1);
    }
    const ot = unpack(old).a, nt = unpack(nw).a;
    if (ot === nt) continue;
    const camp = a.campaign;
    const cc = camp && typeof camp === "object" ? (camps.get(camp.id) || {}).classification : undefined;
    if (cc && typeof cc === "object" && cc.attack) retier(cc, ot, nt);
    if (a.kind === "ip") {
      const rc = (rows.get((a.entity || "").slice(3).split("|", 1)[0]) || {}).classify;
      if (rc && typeof rc === "object" && rc.attack_tiers) retierAddress(rc, ot, nt);
    }
  }
  if (S !== null) ser.scales = seriesOut(S).scales;
}

export const REACT_MISSING_MAX = 8;

/** rollup.address_react: ips.rows[].classify.react (IPS v5; DESIGN.md 30) from the sessions'
 * packed reaction results (rxl / rxh, react.pack), in (start, entity) order. Counts only. */
export function addressReact(ss) {
  const out = { sessions: 0, not_assessed: 0, family: 0, partial: 0, fired: { think: 0, rephrase: 0, follow: 0 },
    contra: Object.fromEntries(RX.CONTRAS.map((c) => [c, 0])), best: null, missing: [], raised: 0,
    behaviour_only: 0 };
  const miss = new Set();
  let bestN = 0;
  for (const s of ss) {
    const c = RX.unpack(s.rxl || 0, s.rxh || 0);
    if (c === null || c.st === null) continue;
    if (c.st === "not_assessed") {
      out.not_assessed++;
      for (const m of c.miss) miss.add(m);
      continue;
    }
    out.sessions++;
    if (c.st === "fired") out.family++;
    else if (c.st === "partial") out.partial++;
    let n = 0;
    for (const [k, x] of [["think", "T"], ["rephrase", "P"], ["follow", "F"]]) {
      if (c[x] === "fired") { out.fired[k]++; n++; }
    }
    for (const k of RX.contraOf(c)) out.contra[k]++;
    if (c.eff === "raised") out.raised++;
    else if (c.eff === "behaviour_only") out.behaviour_only++;
    for (const m of c.miss) miss.add(m);
    if (n > bestN) {
      bestN = n;
      out.best = { sid: s.sid ?? null, think_median_s: c.tm, think_n: c.tn, rephrased: c.rp, follows: c.fo, fired: n };
    }
  }
  out.missing = RX.MISSING_CODES.filter((c) => miss.has(c)).slice(0, REACT_MISSING_MAX);
  return out;
}
