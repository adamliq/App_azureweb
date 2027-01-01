// ARTEX marks and traffic features on one address or session (design 0.1.7 section 14):
// Investigate's "Traffic features" and "ARTEX marks" sections of the IP card, and the session
// panel's Traffic block. Marks are leads, never attribution; traffic features are descriptive.
// Every state comes with a word (colour is never the only cue). No styling is shared with
// "AI tooling recorded".
import { useContext } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync } from "./basic.jsx";
import { fmtNum, fmtTime } from "../format.js";
import { ARTEX_NOTE, ARTEX_CISA_NOTE, MARK_CONF_LABEL, WORKER_REASON, WORKER_EVIDENCE, NAME_BECAUSE, markSourceLabel, HPP_NOTE, HEADERS_MISSING, TRAFFIC_NOTE, MULTI_CLIENT_ROTATION } from "../labels.js";
import { UA_STATE } from "../model/traffic.js";

const list = (xs, n = 8) => { const a = (xs || []).slice(0, n); return a.join(", ") + ((xs || []).length > n ? ` +${(xs || []).length - n}` : ""); };

/** A confidence chip: the word always, a border style per level */
export function ConfChip({ conf }) {
  return <span class={`wp-tag wp-mark-conf c-${conf || "lead"}`} data-testid="mark-conf">{MARK_CONF_LABEL[conf] || conf || "lead"}</span>;
}

/** The reasons of a worker (score points) and its strong-evidence items */
export function workerWhy(w) {
  const r = (w.reasons || []).map((k) => WORKER_REASON[k] || k);
  const ev = (w.evidence || []).map((k) => WORKER_EVIDENCE[k] || WORKER_REASON[k] || k);
  return `score ${fmtNum(w.score)}: ${r.join(", ") || "none"}${ev.length ? `; strong evidence: ${ev.join(", ")}` : ""}${(w.missing || []).includes("short_run") ? "; lifetime not judged (short run)" : ""}`;
}

/** Investigate's ARTEX section of one address */
export function ArtexIpCard({ ip }) {
  const { api, run, investigate, openWorkers } = useContext(Ctx);
  const can = !!run && api.can("ipArtex");
  const q = useAsync(() => (can && ip ? api.q("ipArtex", { ip }) : null), [run?.runId, ip, can]);
  const d = q.data;
  if (!can || !d) return null;
  return <>{d.traffic && <TrafficIpCard row={{ traffic: d.traffic }} />}{d.available && <ArtexSection d={d} ip={ip} investigate={investigate} openWorkers={openWorkers} />}</>;
}

function ArtexSection({ d, ip, investigate, openWorkers }) {
  const none = !d.workers.length && !d.names.length && !d.generic.length && !d.authorized.length;
  const toWorkers = () => openWorkers({ ip });
  return (
    <Card title="ARTEX marks" id="inv-artex" sub={ARTEX_NOTE}>
      <div data-testid="inv-artex">
        {none ? <p class="wp-small wp-muted" style={{ margin: 0 }} data-testid="inv-artex-none">No worker ID or self-naming token from this address in the ingested fields. Absence is not evidence.</p> : <>
          {d.workers.length > 0 && <div class="wp-small"><b>Worker IDs:</b> {d.workers.map((w, i) => <span key={w.id}>{i ? ", " : ""}<button class="wp-link wp-mono" type="button" title={workerWhy(w)} onClick={() => investigate(`worker:${w.id}`)}>{w.id}</button> <ConfChip conf={w.conf} /></span>)}</div>}
          {d.names.length > 0 && <div class="wp-small"><b>Name tokens:</b> {d.names.map((t, i) => <span key={t.class}>{i ? ", " : ""}<button class="wp-link wp-mono" type="button" title={`${fmtNum(t.count)} hits; ${(t.because || []).map((b) => NAME_BECAUSE[b] || b).join(", ") || "a lead"}`} onClick={() => investigate(`name:${t.class}`)}>{t.class}</button> <ConfChip conf={t.conf} /></span>)}</div>}
          {d.generic.length > 0 && <div class="wp-small"><b>Generic prefixes (low):</b> {d.generic.map((g) => g.prefix).join(", ")}</div>}
          {d.authorized.length > 0 && <div class="wp-small" data-testid="inv-artex-auth"><b>Authorised testing:</b> {d.authorized.map((x) => x.id || x.class).join(", ")} <span class="wp-muted">(matches an authorised tester entry; check it is your test)</span></div>}
          {d.byIp?.note && <div class="wp-small wp-muted">{d.byIp.note}.</div>}
          {d.cisa && <div class="wp-small" data-testid="inv-artex-cisa"><b>CISA indicators:</b> {(d.cisa.ids || []).join(", ") || "yes"}</div>}
          <div class="wp-row" style={{ marginTop: "6px" }}><button class="wp-btn sm" type="button" onClick={toWorkers} data-testid="inv-artex-workers">Open in Workers</button></div>
        </>}
        <p class="wp-small wp-muted" style={{ margin: "6px 0 0" }}>{ARTEX_CISA_NOTE}</p>
      </div>
    </Card>
  );
}

/** Investigate's Traffic features section of one address (ips.rows[].traffic) */
export function TrafficIpCard({ row }) {
  const t = row?.traffic;
  if (!t || typeof t !== "object") return null;
  const u = t.ua || {}, h = t.hpp || {};
  return (
    <Card title="Traffic features" id="inv-traffic" sub={TRAFFIC_NOTE}>
      <dl class="wp-kv" data-testid="inv-traffic">
        <dt>User agents</dt><dd>{fmtNum(u.distinct)}{u.capped ? "+" : ""} distinct, at most {fmtNum(u.max_window)} within 5 minutes
          {u.rotating_sessions ? ` \u00b7 ${fmtNum(u.rotating_sessions)} session(s) ${UA_STATE.rotating_sessions}` : ""}
          <div class="wp-small wp-muted">Rotation by one client or several clients behind one address (NAT, proxy) look the same from requests per user agent.</div></dd>
        <dt>Repeated parameters</dt><dd>{h.requests ? <>{fmtNum(h.requests)} requests ({fmtNum(h.conflicting)} with conflicting values, up to {fmtNum(h.max_repeat)} times){h.names?.length ? <>: <span class="wp-mono">{list(h.names)}</span></> : ""}</> : "none"}
          <div class="wp-small wp-muted">{HPP_NOTE}; names only, no values.</div></dd>
      </dl>
    </Card>
  );
}

const pct = (v) => (typeof v === "number" ? `${Math.round(v * 100)}%` : "n/a");
/** The session panel's Traffic block (features.traffic or the compact results[].traffic) */
export function TrafficBlock({ t, multiClient = false }) {
  if (!t) return null;
  const u = t.ua, h = t.hpp, hd = t.headers;
  const uaMiss = (u?.missing || []).join(", ");
  return (
    <div data-testid="session-traffic">
      <h3 title={TRAFFIC_NOTE}>Traffic</h3>
      {multiClient && <p class="wp-small" data-testid="session-traffic-multi" style={{ margin: "0 0 4px" }}>{MULTI_CLIENT_ROTATION}</p>}
      <dl class="wp-kv">
        <dt>User agents</dt><dd>{u ? <>{fmtNum(u.distinct)}{u.capped ? "+" : ""} distinct{u.state ? ` \u00b7 ${UA_STATE[u.state] || u.state}` : uaMiss ? ` \u00b7 not assessed (${uaMiss})` : ""}
          {t.full && u.switch_share !== null && u.switch_share !== undefined ? <span class="wp-small wp-muted"> (switches {pct(u.switch_share)}, median {fmtNum(u.per_ua_median)} requests per user agent, browsers {pct(u.browser_share)})</span> : ""}</> : <span class="wp-muted">not in this report</span>}</dd>
        <dt>Repeated parameters</dt><dd>{h ? (h.requests ? `${fmtNum(h.requests)} requests (${fmtNum(h.conflicting)} conflicting)${h.names?.length ? `: ${list(h.names)}` : ""}` : "none") : <span class="wp-muted">not in this report</span>}
          {(h?.missing || []).includes("pre_redacted") && <span class="wp-small wp-muted"> (the input was redacted before ingestion)</span>}</dd>
        <dt>Header set</dt><dd>{hd ? ((hd.missing || []).includes("no_headers") || !(hd.sets || []).length
          ? <span class="wp-muted">{HEADERS_MISSING.no_headers}</span>
          : <>{fmtNum(hd.sets.length)} set{hd.sets.length === 1 ? "" : "s"}{hd.sources?.length ? ` (${hd.sources.join(", ")})` : ""}{hd.always?.length ? `; always: ${hd.always.join(", ")}` : ""}{hd.sometimes?.length ? `; sometimes: ${hd.sometimes.join(", ")}` : ""}</>)
          : <span class="wp-muted">not in this report</span>}</dd>
        <dt>Payload structure</dt><dd>{t.pv ? <>S {t.pv.state}{t.pv.n ? `: ${fmtNum(t.pv.distinct)} structures over ${fmtNum(t.pv.n)} attack requests` : ""}</> : t.pvState ? `S ${t.pvState}` : <span class="wp-muted">not measured</span>}</dd>
      </dl>
      <div class="wp-small wp-muted">{TRAFFIC_NOTE}</div>
    </div>
  );
}

/** "first – last" of a mark entry */
export const spanText = (x) => (x.first ? `${fmtTime(x.first)} \u2192 ${fmtTime(x.last)}` : "\u2013");
export const sourcesText = (xs) => (xs || []).map(markSourceLabel).join(", ");
