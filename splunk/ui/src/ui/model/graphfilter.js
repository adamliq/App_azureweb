// Graph filtering (splunk/DESIGN.md 13.5, Graph-page filtering): pure functions over the columns
// ReportModel.graph returns (nodes, edges, attrs, dict). The instant mode never rebuilds the
// graph: visible() says which drawn nodes and links pass the filter and the view options, and
// the view turns that into sigma isHidden / isDimmed states. Every function is deterministic and
// O(N + E) per change. No DOM, no storage: the engine worker and Node tests use it as is.
import { strictIp } from "./timeline.js";

/** The attrs encodings (ReportModel.graph writes them, sessionMask reads them). -1 = not applicable. */
export const G_VERDICTS = ["benign", "suspicious", "likely_malicious"];
export const G_TYPES = ["OUTLIER", "CLUSTER", "PATTERN", "CAMPAIGN"];
export const G_TIERS = ["none", "low", "medium", "high"];
// the execution primaries in MATRIX_COLS order (webprint/classify_rules.py)
export const G_EXEC = ["adaptive", "scripted", "interactive", "mixed", "unknown", "ai_suspected", "ai_confirmed"];
export const G_OUTCOMES = ["attempted", "indicated", "confirmed"];
export const G_AI = ["unconfirmed", "suspected", "confirmed"];
export const G_CISA = ["any", "strong", "medium", "weak", "attributed", "shared_egress", "claimed"];
export const G_BASELINE = ["new", "new_in_known_net", "returning"];
// the ES filters of labels.js CTX_FILTERS (without "any"), one bit each in attrs.esf
export const G_ES = ["notables", "open", "prior", "gap", "closed", "ti", "risk", "near"];
export const G_LAYERS = ["frontdoor", "waf", "apim", "appservice", "other"];
/** node kinds and their one-letter codes (the hash's k=) */
export const G_KINDS = ["client", "session", "route", "host", "campaign", "cluster"];
export const KIND_CODE = { client: "c", session: "s", route: "r", host: "h", campaign: "k", cluster: "g" };
export const CODE_KIND = Object.fromEntries(Object.entries(KIND_CODE).map(([k, v]) => [v, k]));
/** attrs.ipf bits of a client node */
export const IPF = Object.freeze({ new: 1, new_in_known_net: 2, returning: 4, cisa: 8, sab: 16, direct: 32, row: 64, allowlisted: 128, al_conflict: 256 });
/** attrs.cisa bits: strength rank in the low two bits (weak 1, medium 2, strong 3), then the role */
export const CISA_BITS = Object.freeze({ weak: 1, medium: 2, strong: 3, attributed: 4, shared: 8, claimed: 16 });
export const SIG_BITS = 31;            // signals with their own bit; bit 31 is "some other signal" (exact list: attrs.sigOPtr / sigOIdx)
export const SIG_OTHER = 0x80000000;
export const RES_PER_IP = 16;

/** The session-level filter keys (they narrow sessions) and the address-level ones (they join a session's client). */
export const SESSION_KEYS = ["verdict", "minRisk", "type", "tier", "exec", "outcome", "ai", "cisa", "pattern", "campaign", "cluster", "signal", "kind", "from", "to"];
export const CLIENT_KEYS = ["baseline", "es", "resource", "layer"];

const list = (v) => (v === null || v === undefined || v === "" ? [] : Array.isArray(v) ? v.filter((x) => x !== null && x !== undefined && x !== "") : [v]);
const numOr = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** A filter with every list key as an array and empty keys dropped (the canonical form). */
export function normFilter(f) {
  const out = {};
  if (!f || typeof f !== "object") return out;
  for (const k of ["verdict", "type", "tier", "exec", "outcome", "ai", "cisa", "kind", "baseline", "es", "layer"]) {
    const v = list(f[k]).map(String);
    if (v.length) out[k] = [...new Set(v)].slice(0, 8);
  }
  for (const k of ["pattern", "campaign", "cluster", "signal", "resource"]) if (typeof f[k] === "string" && f[k]) out[k] = f[k];
  const mr = numOr(f.minRisk);
  if (mr !== null && mr > 0) out.minRisk = Math.min(100, mr);
  const from = numOr(f.from), to = numOr(f.to);
  if (from !== null) out.from = from;
  if (to !== null) out.to = to;
  return out;
}

/** How many filter keys are set ("Filters (n active)"). */
export const activeCount = (f) => Object.keys(normFilter(f)).length;
export const hasClientFilter = (f) => CLIENT_KEYS.some((k) => k in f);

/** CSR adjacency of a drawn graph, built once per graph: {ptr, adj, eid, own}. own[i] is the
 * client of session node i (its "owns" neighbour) or -1. */
export function buildIndex(data) {
  const N = data.nodes.id.length, E = data.edges.src.length;
  const deg = new Uint32Array(N + 1);
  for (let e = 0; e < E; e++) { deg[data.edges.src[e] + 1]++; deg[data.edges.dst[e] + 1]++; }
  for (let i = 0; i < N; i++) deg[i + 1] += deg[i];
  const ptr = deg, fill = ptr.slice(0, N), adj = new Int32Array(2 * E), eid = new Int32Array(2 * E);
  const own = new Int32Array(N).fill(-1);
  for (let e = 0; e < E; e++) {
    const a = data.edges.src[e], b = data.edges.dst[e];
    adj[fill[a]] = b; eid[fill[a]++] = e;
    adj[fill[b]] = a; eid[fill[b]++] = e;
    if (data.edges.kind[e] === "owns") {
      if (data.nodes.kind[b] === "session") own[b] = a; else if (data.nodes.kind[a] === "session") own[a] = b;
    }
  }
  return { n: N, ptr, adj, eid, own };
}

const idxOf = (arr, v) => arr.indexOf(v);
const anyCode = (vals, code, names) => vals.some((v) => names.indexOf(v) === code);

/** Does a session node pass the session-level keys of `f` (normFilter form)? */
function sessionOk(A, D, i, f) {
  if (f.verdict && !anyCode(f.verdict, A.vr[i], G_VERDICTS)) return false;
  if (f.minRisk !== undefined && Math.max(0, A.risk[i]) < f.minRisk) return false;
  if (f.type && !f.type.some((t) => { const b = G_TYPES.indexOf(t); return b >= 0 && (A.typ[i] & (1 << b)); })) return false;
  if (f.tier && !f.tier.some((t) => (t === "ge_medium" ? A.tier[i] >= 2 : A.tier[i] >= 0 && G_TIERS[A.tier[i]] === t))) return false;
  if (f.exec && !anyCode(f.exec, A.exec[i], G_EXEC)) return false;
  if (f.outcome && !f.outcome.some((o) => (o === "none" ? A.outcome[i] < 0 : A.outcome[i] >= 0 && G_OUTCOMES[A.outcome[i]] === o))) return false;
  if (f.ai && !anyCode(f.ai, A.ai[i], G_AI)) return false;
  if (f.cisa && !f.cisa.some((c) => cisaBitsWant(A.cisa[i], c))) return false;
  if (f.pattern) {
    const p = idxOf(D.patterns, f.pattern);
    let ok = false;
    for (let j = A.patPtr[i]; j < A.patPtr[i + 1]; j++) if (A.patIdx[j] === p) { ok = true; break; }
    if (!ok) return false;
  }
  if (f.campaign && (A.camp[i] < 0 || D.campaigns[A.camp[i]] !== f.campaign)) return false;
  if (f.cluster && (A.clu[i] < 0 || D.clusters[A.clu[i]] !== f.cluster)) return false;
  if (f.signal) {
    // a signal with its own bit; else the exact CSR of the other signals (a signal no drawn
    // session has matches none: never the shared SIG_OTHER bit alone)
    const b = idxOf(D.signals, f.signal);
    if (b >= 0 && b < SIG_BITS) { if (!(A.sig[i] & (1 << b))) return false; }
    else {
      const o = D.signalsOther ? idxOf(D.signalsOther, f.signal) : -1;
      if (o < 0 || !(A.sig[i] & SIG_OTHER) || !A.sigOPtr) return false;
      let ok = false;
      for (let j = A.sigOPtr[i]; j < A.sigOPtr[i + 1]; j++) if (A.sigOIdx[j] === o) { ok = true; break; }
      if (!ok) return false;
    }
  }
  if (f.kind && !anyCode(f.kind, A.ek[i], D.kinds)) return false;
  if (f.from !== undefined && !(A.end[i] >= f.from)) return false;
  if (f.to !== undefined && !(A.start[i] <= f.to)) return false;
  return true;
}

/** cisaWant over the attrs.cisa bits */
export function cisaBitsWant(b, want) {
  if (b < 0) return false;
  switch (want) {
    case "any": return true;
    case "weak": case "medium": case "strong": return (b & 3) === CISA_BITS[want];
    case "attributed": return !!(b & CISA_BITS.attributed);
    case "shared_egress": return !!(b & CISA_BITS.shared);
    case "claimed": return !!(b & CISA_BITS.claimed);
    default: return true;
  }
}

/** Does a client node pass the address-level keys of `f`? (a client without a Threat IPs row fails any of them) */
export function clientOk(A, D, i, f) {
  if (!hasClientFilter(f)) return true;
  if (!(A.ipf[i] & IPF.row)) return false;
  if (f.baseline && !f.baseline.some((b) => G_BASELINE.includes(b) && (A.ipf[i] & IPF[b]))) return false;
  if (f.es && !f.es.some((e) => { const b = G_ES.indexOf(e); return b >= 0 && (A.esf[i] & (1 << b)); })) return false;
  if (f.resource) {
    const r = idxOf(D.resources, f.resource);
    let ok = false;
    for (let j = A.resPtr[i]; j < A.resPtr[i + 1]; j++) if (A.resIdx[j] === r) { ok = true; break; }
    if (!ok) return false;
  }
  if (f.layer && !f.layer.some((l) => { const b = D.layers.indexOf(l); return b >= 0 && (A.layer[i] & (1 << b)); })) return false;
  return true;
}

/** Uint8Array over the nodes: 1 for a session node that passes the filter (its client included). */
export function sessionMask(data, f, index = null) {
  const nf = normFilter(f), A = data.attrs, D = data.dict, N = data.nodes.id.length;
  const ix = index || buildIndex(data);
  const out = new Uint8Array(N);
  const cf = hasClientFilter(nf);
  const cache = new Int8Array(N);   // 0 unknown, 1 pass, 2 fail (per client)
  for (let i = 0; i < N; i++) {
    if (data.nodes.kind[i] !== "session" || !sessionOk(A, D, i, nf)) continue;
    if (cf) {
      const c = ix.own[i];
      if (c < 0) continue;
      if (!cache[c]) cache[c] = clientOk(A, D, c, nf) ? 1 : 2;
      if (cache[c] !== 1) continue;
    }
    out[i] = 1;
  }
  return out;
}

/**
 * Which nodes and links show: {nodes, edges (Uint8Array, 1 = shown), counts}. Sessions pass the
 * mask; a client shows with a shown session, a route when a shown session requests it, a host when
 * a shown route is on it, a campaign or cluster when a shown session links to it. Then the kind
 * toggles, the neighbourhood of `sel` (depth 1-3, through shown nodes) and "hide isolated" apply.
 * view: {kinds: Set|array of node kinds, depth, isolated}; sel: a node index or null.
 */
export function visible(index, data, f, view = {}, sel = null) {
  const N = data.nodes.id.length, E = data.edges.src.length, K = data.nodes.kind, EK = data.edges.kind;
  const S = data.edges.src, T = data.edges.dst;
  const mask = sessionMask(data, f, index);
  const vis = new Uint8Array(N);
  let matched = 0, sessions = 0;
  for (let i = 0; i < N; i++) if (K[i] === "session") { sessions++; if (mask[i]) { vis[i] = 1; matched++; } }
  // upward propagation, one pass per level: session -> client / route / campaign / cluster, then route -> host
  for (let e = 0; e < E; e++) {
    const a = S[e], b = T[e], k = EK[e];
    if (k === "owns" || k === "request" || k === "campaign" || k === "cluster") {
      const s = K[a] === "session" ? a : K[b] === "session" ? b : -1;
      if (s >= 0 && mask[s]) vis[s === a ? b : a] = 1;
    }
  }
  for (let e = 0; e < E; e++) {
    if (EK[e] !== "on") continue;
    const a = S[e], b = T[e];
    const r = K[a] === "route" ? a : b, h = r === a ? b : a;
    if (vis[r] && K[h] === "host") vis[h] = 1;
  }
  // kind toggles apply after propagation
  const kinds = view.kinds ? new Set(view.kinds) : null;
  if (kinds) for (let i = 0; i < N; i++) if (vis[i] && !kinds.has(K[i])) vis[i] = 0;
  // neighbours of the selection: a BFS through shown nodes, intersected
  const depth = Math.max(0, Math.min(3, Number(view.depth) | 0));
  if (depth > 0 && Number.isInteger(sel) && sel >= 0 && sel < N) {
    const seen = new Uint8Array(N);
    seen[sel] = 1;
    let frontier = [sel];
    for (let d = 0; d < depth && frontier.length; d++) {
      const next = [];
      for (const u of frontier) {
        for (let j = index.ptr[u]; j < index.ptr[u + 1]; j++) {
          const w = index.adj[j];
          if (!seen[w] && vis[w]) { seen[w] = 1; next.push(w); }
        }
      }
      frontier = next;
    }
    // the selection itself shows only when the filter and the kind toggles show it: a hidden
    // node is never drawn again on its own (its shown neighbours still are)
    for (let i = 0; i < N; i++) vis[i] = seen[i] && vis[i] ? 1 : 0;
  }
  if (view.isolated) {
    const keep = new Uint8Array(N);
    for (let e = 0; e < E; e++) if (vis[S[e]] && vis[T[e]] && S[e] !== T[e]) { keep[S[e]] = 1; keep[T[e]] = 1; }
    for (let i = 0; i < N; i++) if (vis[i] && !keep[i] && i !== sel) vis[i] = 0;
  }
  const edges = new Uint8Array(E);
  let nShown = 0, eShown = 0, sShown = 0;
  for (let e = 0; e < E; e++) if (vis[S[e]] && vis[T[e]]) { edges[e] = 1; eShown++; }
  for (let i = 0; i < N; i++) if (vis[i]) { nShown++; if (K[i] === "session") sShown++; }
  return { nodes: vis, edges, mask, counts: { nodes: nShown, nodesTotal: N, edges: eShown, edgesTotal: E, matched, sessions, sessionsShown: sShown } };
}

/** The shown degree of every node (the Table view's Links column). */
export function shownDegree(index, vis) {
  const N = index.n, out = new Uint32Array(N);
  for (let i = 0; i < N; i++) {
    if (!vis.nodes[i]) continue;
    for (let j = index.ptr[i]; j < index.ptr[i + 1]; j++) if (vis.edges[index.eid[j]]) out[i]++;
  }
  return out;
}

/** Find: a case-folded substring match over the labels of shown nodes, the first `max` in node order. */
export function search(data, q, vis, max = 20) {
  const t = String(q ?? "").trim().toLowerCase();
  if (!t) return [];
  const out = [];
  const L = data.nodes.label;
  for (let i = 0; i < L.length && out.length < max; i++) {
    if (vis && !vis.nodes[i]) continue;
    if (String(L[i] ?? "").toLowerCase().includes(t)) out.push({ i, label: String(L[i] ?? ""), kind: data.nodes.kind[i] });
  }
  return out;
}

/** The status line: "Showing n of N nodes and e of E links · m of S drawn sessions match · d sessions in scope not drawn (node cap C)." */
export function statusText(counts, { dropped = 0, maxNodes = 0, mode = "hide", fmt = (n) => Number(n).toLocaleString("en-US") } = {}) {
  if (!counts) return "";
  const verb = mode === "dim" ? "Highlighting" : "Showing";
  let s = `${verb} ${fmt(counts.nodes)} of ${fmt(counts.nodesTotal)} nodes and ${fmt(counts.edges)} of ${fmt(counts.edgesTotal)} links`;
  s += ` \u00b7 ${fmt(counts.matched)} of ${fmt(counts.sessions)} drawn sessions match`;
  if (dropped > 0) s += ` \u00b7 ${fmt(dropped)} session${dropped === 1 ? "" : "s"} in scope not drawn (node cap ${fmt(maxNodes)})`;
  return `${s}.`;
}

/** The presets of the filter bar: name -> filter patch. */
export const PRESETS = {
  malicious: { verdict: ["likely_malicious"] },
  cisa: { cisa: ["any"] },
  confirmed: { outcome: ["confirmed"] },
};

// ------------------------------------------------------------------ the #graph?... hash
export const G_SCOPES = ["anomalies", "all", "entity", "campaign", "cluster"];
export const G_ENTITY_KINDS = ["ip", "net", "key", "origin", "ip+ua", "user"];
export const MAX_NODES_MIN = 100;
export const MAX_NODES_MAX = 20000;
/** A session's risk is the analyst risk score, 0 (benign) to 10 (confirmed compromise) */
export const RISK_MAX = 10;
const HASH_ENUMS = {
  v: ["verdict", G_VERDICTS], tier: ["tier", [...G_TIERS, "ge_medium"]], exec: ["exec", G_EXEC], outcome: ["outcome", [...G_OUTCOMES, "none"]],
  ai: ["ai", G_AI], cisa: ["cisa", G_CISA], seen: ["baseline", G_BASELINE], layer: ["layer", G_LAYERS], kind: ["kind", G_ENTITY_KINDS], es: ["es", G_ES],
};
const HASH_IDS = { pat: ["pattern", /^[A-Za-z0-9_.:-]{1,64}$/], camp: ["campaign", /^[A-Za-z0-9_.:-]{1,64}$/], cl: ["cluster", /^[A-Za-z0-9_.:-]{1,64}$/],
  res: ["resource", /^[A-Za-z0-9._()-]{1,90}$/] };
const cps = (s) => [...String(s)];
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const INT = /^-?\d{1,12}$/;

/** A scope id from a link: one exact address (with an optional "|<user agent>"), a user, key,
 * origin or network entity, or a campaign or cluster id; null when it is none of them. */
export function validScopeId(scope, id) {
  if (typeof id !== "string" || !id) return null;
  if (scope === "campaign" || scope === "cluster") return /^[A-Za-z0-9_-]{1,32}$/.test(id) ? id : null;
  if (scope !== "entity" || CONTROL.test(id)) return null;
  if (id.startsWith("ip:")) {
    const bar = id.indexOf("|");
    const ip = strictIp(bar < 0 ? id.slice(3) : id.slice(3, bar));
    if (!ip) return null;
    if (bar < 0) return `ip:${ip}`;
    const ua = id.slice(bar + 1);
    return cps(ua).length <= 64 ? `ip:${ip}|${ua}` : null;
  }
  const m = /^(user|key|origin|net):/.exec(id);
  return m && cps(id).length - m[0].length <= 128 && cps(id).length > m[0].length ? id : null;
}

/**
 * Parse the query of "#graph?..." into {state, invalid}: state = {scope, id, filter, view:
 * {mode, kinds, depth, isolated}, max, q, tl}; every key is checked, unknown keys are ignored and
 * an invalid value is dropped (invalid = true).
 */
export function parseGraphParams(qs) {
  const p = qs instanceof URLSearchParams ? qs : new URLSearchParams(String(qs || ""));
  const st = { scope: null, id: null, filter: {}, view: {}, max: null, q: null, tl: null };
  let invalid = false;
  const bad = () => { invalid = true; };
  const sc = p.get("scope");
  if (sc !== null) { if (G_SCOPES.includes(sc)) st.scope = sc; else bad(); }
  const id = p.get("id");
  if (id !== null) { const v = validScopeId(st.scope, id); if (v) st.id = v; else bad(); }
  for (const [k, [key, vals]] of Object.entries(HASH_ENUMS)) {
    const raw = p.get(k);
    if (raw === null) continue;
    const parts = raw.split(",").filter(Boolean);
    if (!parts.length || parts.length > 8 || !parts.every((x) => vals.includes(x))) { bad(); continue; }
    st.filter[key] = [...new Set(parts)];
  }
  for (const [k, [key, re]] of Object.entries(HASH_IDS)) {
    const raw = p.get(k);
    if (raw === null) continue;
    if (re.test(raw)) st.filter[key] = raw; else bad();
  }
  const risk = p.get("risk");
  if (risk !== null) { const n = Number(risk); if (INT.test(risk) && n >= 0 && n <= RISK_MAX) { if (n > 0) st.filter.minRisk = n; } else bad(); }
  for (const k of ["from", "to"]) {
    const raw = p.get(k);
    if (raw === null) continue;
    if (INT.test(raw) && Number(raw) >= 0) st.filter[k] = Number(raw); else bad();
  }
  const q = p.get("q");
  if (q !== null) { if (cps(q).length <= 64 && !CONTROL.test(q)) st.q = q; else bad(); }
  const mode = p.get("mode");
  if (mode !== null) { if (mode === "hide" || mode === "dim") st.view.mode = mode; else bad(); }
  const k = p.get("k");
  if (k !== null) {
    const parts = k.split(",").filter(Boolean);
    if (parts.length <= 6 && parts.every((x) => x in CODE_KIND)) st.view.kinds = G_KINDS.filter((n) => parts.includes(KIND_CODE[n])); else bad();
  }
  const d = p.get("d");
  if (d !== null) { if (/^[0-3]$/.test(d)) st.view.depth = Number(d); else bad(); }
  const iso = p.get("iso");
  if (iso !== null) { if (iso === "0" || iso === "1") st.view.isolated = iso === "1"; else bad(); }
  const max = p.get("max");
  if (max !== null) { const n = Number(max); if (INT.test(max) && n >= MAX_NODES_MIN && n <= MAX_NODES_MAX) st.max = n; else bad(); }
  const tl = p.get("tl");
  if (tl !== null) { const a = strictIp(tl.slice(0, 64)); if (a) st.tl = a; else bad(); }
  return { state: st, invalid };
}

/** The query string of a graph state (only valid values; the inverse of parseGraphParams). */
export function graphParams(st) {
  const p = new URLSearchParams();
  if (!st) return "";
  if (st.scope && G_SCOPES.includes(st.scope) && st.scope !== "anomalies") p.set("scope", st.scope);
  const id = st.scope && st.scope !== "anomalies" && st.scope !== "all" ? validScopeId(st.scope, st.id) : null;
  if (id) p.set("id", id);
  const f = normFilter(st.filter);
  for (const [k, [key, vals]] of Object.entries(HASH_ENUMS)) {
    const v = (f[key] || []).filter((x) => vals.includes(x));
    if (v.length) p.set(k, v.join(","));
  }
  for (const [k, [key, re]] of Object.entries(HASH_IDS)) if (f[key] && re.test(f[key])) p.set(k, f[key]);
  if (f.minRisk) p.set("risk", String(Math.round(f.minRisk)));
  for (const k of ["from", "to"]) if (f[k] !== undefined && f[k] >= 0) p.set(k, String(Math.floor(f[k])));
  if (st.q && cps(st.q).length <= 64 && !CONTROL.test(st.q)) p.set("q", st.q);
  const v = st.view || {};
  if (v.mode === "dim") p.set("mode", "dim");
  if (Array.isArray(v.kinds) && v.kinds.length < G_KINDS.length) p.set("k", G_KINDS.filter((n) => v.kinds.includes(n)).map((n) => KIND_CODE[n]).join(","));
  if (v.depth) p.set("d", String(Math.max(0, Math.min(3, v.depth | 0))));
  if (v.isolated) p.set("iso", "1");
  if (st.max && st.max !== 5000 && st.max >= MAX_NODES_MIN && st.max <= MAX_NODES_MAX) p.set("max", String(st.max));
  const tl = st.tl ? strictIp(String(st.tl)) : null;
  if (tl) p.set("tl", tl);
  return p.toString();
}

/** from / to clamped to the report window (epoch seconds), dropped when outside it. */
export function clampTime(filter, window) {
  const f = { ...filter };
  const w0 = Date.parse(window?.start || ""), w1 = Date.parse(window?.end || "");
  if (!Number.isFinite(w0) || !Number.isFinite(w1)) return f;
  const lo = Math.floor(w0 / 1000), hi = Math.ceil(w1 / 1000);
  for (const k of ["from", "to"]) if (typeof f[k] === "number") f[k] = Math.max(lo, Math.min(hi, f[k]));
  if (typeof f.from === "number" && typeof f.to === "number" && f.from > f.to) { delete f.from; delete f.to; }
  return f;
}

// ------------------------------------------------------------------ the Table view
const VERDICT_TEXT = { likely_malicious: "Likely malicious", suspicious: "Suspicious", benign: "Benign" };
const isoUtc = (t) => (Number.isFinite(t) ? `${new Date(t * 1000).toISOString().slice(0, 19).replace("T", " ")} UTC` : "");

/** The Nodes tab rows: shown nodes (all: every drawn node), in node order. mode "dim" says Dimmed for the rest. */
export function nodeRows(data, vis, deg, { all = false, mode = "hide" } = {}) {
  const out = [], A = data.attrs, N = data.nodes.id.length;
  for (let i = 0; i < N; i++) {
    const shown = !vis || vis.nodes[i];
    if (!shown && !all) continue;
    const kind = data.nodes.kind[i], ses = kind === "session";
    out.push({ key: String(i), i, kind, label: String(data.nodes.label[i] ?? ""), sid: data.nodes.sid[i] || null,
      type: ses ? data.nodes.type[i] || "normal" : "", verdict: ses && A && A.vr[i] >= 0 ? VERDICT_TEXT[G_VERDICTS[A.vr[i]]] : "",
      risk: ses && A && A.risk[i] >= 0 ? A.risk[i] : null, start: ses && A ? isoUtc(A.start[i]) : "",
      links: deg ? deg[i] : 0, shown: shown ? "Yes" : mode === "dim" ? "Dimmed" : "Hidden" });
  }
  return out;
}

/** The Links tab rows: shown links (the "Graph links" columns). */
export function linkRows(data, vis) {
  const out = [], E = data.edges.src.length;
  for (let e = 0; e < E; e++) {
    if (vis && !vis.edges[e]) continue;
    const a = data.edges.src[e], b = data.edges.dst[e];
    out.push({ k: e, a: String(data.nodes.label[a] ?? ""), ak: data.nodes.kind[a], b: String(data.nodes.label[b] ?? ""), bk: data.nodes.kind[b],
      kind: data.edges.kind[e], sid: data.nodes.sid[a] || data.nodes.sid[b] || null });
  }
  return out;
}

export const NODE_COLS = [["kind", "Kind"], ["label", "Label"], ["type", "Type"], ["verdict", "Verdict"], ["risk", "Risk"], ["start", "Start (UTC)"], ["links", "Links"], ["shown", "Shown"]];
export const LINK_COLS = [["a", "From"], ["ak", "Kind"], ["kind", "Link"], ["b", "To"], ["bk", "Kind"]];

/** "Graph of N nodes and E links. Use Find or the Table view to reach nodes by keyboard." */
export const canvasLabel = (n, e, fmt = (x) => Number(x).toLocaleString("en-US")) =>
  `Graph of ${fmt(n)} nodes and ${fmt(e)} links. Use Find or the Table view to reach nodes by keyboard.`;
