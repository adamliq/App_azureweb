// The IP allow-list in the app (DESIGN.md 29, splunk/DESIGN.md 27): the Settings card, the import
// preview, the "Allow-list this IP" confirm, the badges, the "Show allow-listed" toggle and the
// conflict banners. The list lives in the engine's per-user storage (settings/allowlist.json),
// never in web storage; every change goes through the engine worker (no REST, nothing leaves the
// browser). Reasons and file contents are untrusted text: Preact text nodes only, never HTML.
import { useContext, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync } from "./basic.jsx";
import { fmtNum, DASH } from "../format.js";
import { download, exportName, copyText } from "../download.js";
import { focusablesOf, trapNext } from "./IpTimelapse.jsx";
import { MESSAGES, MAX_BYTES, REASON_MAX, display, expiresEpoch } from "../../engine/allowlist.js";
import { checkItem, conflictText, widerNet, CONFLICT_LABEL, Matcher } from "../model/allowlist.js";

export const AL_TEXT = {
  name: "IP allow-list",
  sub: "Addresses you trust. They are still analysed and shown, marked Allow-listed. Their findings stay out of verdicts, Threat IPs ranking and alerts. A CISA or threat-intel hit on one is always shown as a conflict.",
  badge: "Allow-listed",
  conflict: "Allow-listed \u00b7 conflict",
  memory: "This browser keeps no storage for the app here (private browsing or blocked storage): the list lasts only for this tab.",
  readOnly: "Imported reports are read-only: the list is not applied to them.",
};

/** Extra width of a table's Verdict column when the run has an applied list (the widest badge, "Allow-listed \u00b7 conflict") */
export const AL_BADGE_W = 176;

/** Text of an error or warning code (the engine's fixed messages) */
export const codeText = (code) => MESSAGES[code] || code;
/** YYYY-MM-DD of today plus n days (UTC), from the clock: data entry only, never a result */
export const dayPlus = (n, now = Date.now()) => new Date(now + n * 86400e3).toISOString().slice(0, 10);

/** The badge of a mark: "suppressed" / "listed" (muted) or "conflict" (red, with the reasons) */
export function AllowlistBadge({ mark, why = null }) {
  if (!mark) return null;
  if (mark === "conflict") {
    const t = `Allow-listed, but shown: ${conflictText(why) || "conflict"}. Never hidden.`;
    return <span class="wp-tag wp-al-badge conflict" data-testid="al-badge-conflict" title={t}><span aria-hidden="true">{"\u26a0"} </span>{AL_TEXT.conflict}</span>;
  }
  return <span class="wp-tag wp-al-badge" data-testid="al-badge" title="On the IP allow-list: left out of verdicts, rankings and alerts">{AL_TEXT.badge}</span>;
}

/** The global "Show allow-listed (N)" toggle (Overview, Anomalies, Threat IPs, Graph); page memory only */
export function AllowlistToggle({ n }) {
  const { showAl, setShowAl } = useContext(Ctx);
  const label = `Show allow-listed (${fmtNum(n || 0)})`;
  return (
    <button class={`wp-btn sm${showAl ? " on" : ""}`} type="button" aria-pressed={showAl ? "true" : "false"} aria-label={label} data-testid="al-toggle"
      title={showAl ? "Allow-listed findings are shown, greyed, at the end" : "Allow-listed findings without a conflict are hidden"} onClick={() => setShowAl(!showAl)}>{label}</button>
  );
}

/** The notes and the conflict banner of a run with an applied list ({info}: allowlistInfo) */
export function AllowlistBanners({ info, what = "addresses", hidden = null, onInvestigate = null }) {
  if (!info) return null;
  const nc = info.conflicts.length + (info.conflicts_more || 0);
  const h = hidden ?? info.suppressed.ips;
  return (
    <div class="wp-banners" style={{ padding: 0 }} data-testid="al-banners">
      {h > 0 && <div class="wp-banner info" data-testid="al-note">{fmtNum(h)} allow-listed {what} not counted (on the IP allow-list, no conflict). Use Show allow-listed to see them.</div>}
      {nc > 0 && <div class="wp-banner error" role="status" data-testid="al-conflict-banner">
        <span><span aria-hidden="true">{"\u26a0"} </span><b>Conflict:</b> {fmtNum(nc)} allow-listed {nc === 1 ? "address hits" : "addresses hit"} CISA indicators or threat intel and {nc === 1 ? "is" : "are"} shown.{" "}
          {info.conflicts.slice(0, 5).map((c, i) => <span key={c.ip}>{i ? ", " : ""}{onInvestigate
            ? <button class="wp-link wp-mono" type="button" onClick={() => onInvestigate(c.ip)} title={`Investigate ${c.ip}: ${conflictText(c.why)}`}>{c.ip}</button>
            : <span class="wp-mono">{c.ip}</span>} ({conflictText(c.why)})</span>)}{nc > 5 ? ", \u2026" : ""}</span>
      </div>}
    </div>
  );
}

/** Can focus go back to this element (still in the page, shown, enabled, not the body)? */
const canRefocus = (el) => !!el && el !== document.body && el.isConnected && !el.disabled && el.getClientRects().length > 0;

/** A modal dialog: focus trap, Esc closes, focus goes back to the opener, else to returnTo() (an
 * element), else to the page panel; never to the body (a removed or disabled opener) */
export function Modal({ title, onClose, children, testid = "al-dialog", wide = false, returnTo = null }) {
  const box = useRef(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  const backRef = useRef(returnTo);
  backRef.current = returnTo;
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const first = focusablesOf(box.current).find((x) => x.tagName !== "BUTTON" || !x.classList.contains("x")) || box.current;
    first?.focus();
    const onKey = (e) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeRef.current?.(); return; }
      if (e.key !== "Tab") return;
      const nx = trapNext(focusablesOf(box.current), document.activeElement, e.shiftKey);
      if (nx) { e.preventDefault(); nx.focus(); }
    };
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("keydown", onKey, true);
      const back = backRef.current?.() || null;
      const to = canRefocus(opener) ? opener : canRefocus(back) ? back : document.getElementById("wp-panel");
      to?.focus?.({ preventScroll: true });
    };
  }, []);
  return (
    <div class="wp-modal-wrap">
      <div class="wp-drawer-backdrop" aria-hidden="true" onClick={() => onClose()} />
      <div class={`wp-modal${wide ? " wide" : ""}`} role="dialog" aria-modal="true" aria-labelledby={`${testid}-title`} ref={box} tabIndex={-1} data-testid={testid}>
        <div class="wp-card-head"><h2 id={`${testid}-title`}>{title}</h2>
          <button class="wp-iconbtn x" type="button" aria-label="Close" onClick={() => onClose()}>{"\u2715"}</button></div>
        {children}
      </div>
    </div>
  );
}

/**
 * Expiry choice: none, 30 or 90 days, or a date. An expiry with a time of day (from an import) is
 * kept as it is, and keeps its time when only the date is changed. A cleared date is "" (not
 * null, which means never): the forms refuse it until a date is chosen or "never" is picked.
 */
function ExpiryField({ value, onChange, id }) {
  const [kind, setKind] = useState(value ? "date" : "none");
  const set = (k) => { setKind(k); onChange(k === "none" ? null : k === "30" ? dayPlus(30) : k === "90" ? dayPlus(90) : value || dayPlus(30)); };
  const day = value ? value.slice(0, 10) : "";
  const time = value && value.length > 10 ? value.slice(10) : "";
  return (
    <span class="wp-row" style={{ gap: "6px" }}>
      <label class="wp-field">Expires<select value={kind} onChange={(e) => set(e.target.value)} aria-label="Expires" data-testid={`${id}-expires`}>
        <option value="none">never</option><option value="30">in 30 days</option><option value="90">in 90 days</option><option value="date">on a date</option></select></label>
      {kind !== "none" && <label class="wp-field">Date (UTC)<input type="date" value={day} aria-invalid={day ? "false" : "true"}
        onInput={(e) => onChange(e.target.value ? e.target.value + time : "")} data-testid={`${id}-date`} /></label>}
      {kind !== "none" && time && <span class="wp-small wp-muted" data-testid={`${id}-time`}>at {time.slice(1).replace(/Z$/, "")} UTC</span>}
    </span>
  );
}

/**
 * "Allow-list this IP…": the exact address (default) or its /24 (/64), editable; a reason (required),
 * an expiry, what it would hide in this run, and the conflict wording when the address has CISA or
 * threat-intel evidence. On confirm the engine adds it and re-applies it to the open runs.
 */
export function AllowIpDialog({ ip, onClose, entry = null }) {
  const { api, run, alSet, toast } = useContext(Ctx);
  const wide = widerNet(ip);
  const [choice, setChoice] = useState(entry ? "custom" : "exact");
  const [text, setText] = useState(entry ? display(entry.net) : ip);
  const [reason, setReason] = useState(entry?.reason || "");
  const [expires, setExpires] = useState(entry?.expires || null);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const chk = checkItem(text);
  const net = chk.code === null ? chk.net : null;
  const pv = useAsync(() => (net && run && api.can("allowlistPreviewIp") ? api.q("allowlistPreviewIp", { net }) : null), [net, run?.runId]);
  const p = pv.data;
  const badExp = expires !== null && expiresEpoch(expires) === null;
  const ok = !!net && reason.trim().length > 0 && !badExp && (!chk.broad || ack) && !busy;
  const pick = (c) => { setChoice(c); setText(c === "wide" && wide ? display(wide) : ip); setAck(false); };
  const save = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await alSet({ add: [{ ip: net, reason: reason.trim(), expires, added: entry?.added || dayPlus(0) }] });
      if (r?.saved) { toast(entry ? "Allow-list entry updated" : `Allow-listed ${display(net)}${p?.conflict?.length ? " (shown as a conflict)" : ""}`, "info"); onClose(true); }
      else if (r?.errors?.length) setErr(r.errors.map((e) => `${e.code}: ${e.message}`).join("; "));
    } catch (e) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Modal title={entry ? "Edit allow-list entry" : "Allow-list this IP"} onClose={() => onClose(false)} testid="al-ip-dialog">
      <div class="wp-al-form">
        {!entry && <div class="wp-seg" role="group" aria-label="What to allow-list">
          <button type="button" aria-pressed={choice === "exact" ? "true" : "false"} onClick={() => pick("exact")}>Exact address</button>
          {wide && <button type="button" aria-pressed={choice === "wide" ? "true" : "false"} onClick={() => pick("wide")}>Its range {wide.slice(wide.indexOf("/"))}</button>}
        </div>}
        <label class="wp-field">IP or CIDR<input class="wp-mono" value={text} onInput={(e) => { setText(e.target.value); setChoice("custom"); setAck(false); }} disabled={!!entry}
          aria-invalid={chk.code ? "true" : "false"} aria-describedby="al-ip-err" data-testid="al-ip-input" /></label>
        <div id="al-ip-err" class="wp-small wp-warntext" aria-live="polite">{text.trim() && chk.code ? codeText(chk.code) : ""}</div>
        <label class="wp-field">Reason (required){" "}<input value={reason} maxLength={REASON_MAX} onInput={(e) => setReason(e.target.value)} data-testid="al-reason" placeholder="e.g. Qualys external scan, CHG-1234" /></label>
        <ExpiryField value={expires} onChange={setExpires} id="al-ip" />
        {badExp && <div class="wp-small wp-warntext">{codeText("expires")}</div>}
        {chk.broad && <label class="wp-check wp-small wp-warntext"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} data-testid="al-broad-ack" />
          {codeText("broad")}: I want to allow-list this whole range.</label>}
        {p && <p class="wp-small" data-testid="al-preview" style={{ margin: "4px 0" }}>In this run: {fmtNum(p.rows)} listed {p.rows === 1 ? "address" : "addresses"}, {fmtNum(p.anomalies)} {p.anomalies === 1 ? "anomaly" : "anomalies"}; hides {fmtNum(p.hides)} {p.hides === 1 ? "anomaly" : "anomalies"}.</p>}
        {p?.conflict?.length > 0 && <div class="wp-banner error" data-testid="al-dialog-conflict"><span><span aria-hidden="true">{"\u26a0"} </span>This address has {conflictText(p.conflict)}: it will be shown as a conflict, not hidden.</span></div>}
        <p class="wp-small wp-muted" style={{ margin: "4px 0" }}>Saved in this browser's engine storage for your Splunk user; applied to the open analyses. Scores and verdicts are kept.</p>
        {err && <div class="wp-banner error" role="alert">{err}</div>}
        <div class="wp-row" style={{ justifyContent: "flex-end" }}>
          <button class="wp-btn" type="button" onClick={() => onClose(false)}>Cancel</button>
          <button class="wp-btn primary" type="button" disabled={!ok} onClick={save} data-testid="al-confirm">{entry ? "Save" : "Allow-list"}</button>
        </div>
      </div>
    </Modal>
  );
}

/** "Remove from allow-list" confirm */
export function RemoveDialog({ entry, onClose }) {
  const { alSet, toast } = useContext(Ctx);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try { const r = await alSet({ remove: [entry.net] }); if (r?.saved) { toast(`Removed ${display(entry.net)} from the allow-list`, "info"); onClose(true); } }
    catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  return (
    <Modal title="Remove from allow-list" onClose={() => onClose(false)} testid="al-remove-dialog">
      <p>Remove <span class="wp-mono">{display(entry.net)}</span>{entry.reason ? <> ({entry.reason})</> : null} from the IP allow-list? Its findings count again in the open analyses.</p>
      <div class="wp-row" style={{ justifyContent: "flex-end" }}>
        <button class="wp-btn" type="button" onClick={() => onClose(false)}>Cancel</button>
        <button class="wp-btn danger" type="button" disabled={busy} onClick={go} data-testid="al-remove-confirm">Remove</button>
      </div>
    </Modal>
  );
}

/** The entry of the current list that covers an address (most specific), or null */
export function useAllowEntry(ip) {
  const { alMatcher } = useContext(Ctx);
  return ip && alMatcher ? alMatcher.find(ip) : null;
}

/** The row action: "Allow-list this IP…" or, when listed, "Remove from allow-list". The dialogs
 * open at the page level (app.jsx alAsk), outside the table row and its click handler. */
export function AllowlistAction({ ip, compact = false }) {
  const { api, run, alAsk } = useContext(Ctx);
  const e = useAllowEntry(ip);
  if (!api.has("allowlistSet") || !alAsk) return null;
  const stop = (ev) => ev.stopPropagation();
  const ro = !!run?.readOnly;
  const label = e ? `Remove ${ip} from allow-list` : `Allow-list this IP ${ip}`;
  return (
    <button class={`wp-btn sm${compact ? " wp-al-act" : ""}`} type="button" tabIndex={compact ? -1 : 0} aria-label={label} data-testid={e ? "al-remove" : "al-add"}
      title={ro && !e ? `${label}. ${AL_TEXT.readOnly}` : label} onKeyDown={stop}
      onClick={(ev) => { ev.stopPropagation(); alAsk(e ? { kind: "rm", entry: e } : { kind: "add", ip }); }}>
      {e ? (compact ? "Remove\u2026" : "Remove from allow-list") : (compact ? "Allow-list\u2026" : "Allow-list this IP\u2026")}</button>
  );
}

/** The page-level dialogs of alAsk ({kind: "add", ip} | {kind: "rm", entry} | {kind: "import", src}) */
export function AllowlistDialogs({ ask, onClose }) {
  if (!ask) return null;
  if (ask.kind === "add") return <AllowIpDialog ip={ask.ip} onClose={onClose} />;
  if (ask.kind === "rm") return <RemoveDialog entry={ask.entry} onClose={onClose} />;
  if (ask.kind === "import") return <ImportDialog src={ask.src} onClose={onClose} />;
  return null;
}

/** The Investigate banner of an allow-listed address or entity, with its actions */
export function AllowlistBanner({ ip }) {
  const { api, run, alGen } = useContext(Ctx);
  const st = useAsync(() => (ip && run && api.can("allowlistOf") ? api.q("allowlistOf", { ip }) : null), [ip, run?.runId, alGen]);
  const cur = useAllowEntry(ip);
  const d = st.data;
  if (!ip || !api.has("allowlistSet")) return null;
  const listed = d?.listed;
  const conflict = listed && d.conflict.length > 0;
  const by = listed ? `${display(d.net)}${d.reason ? `: ${d.reason}` : ""}${d.expires ? ` (expires ${d.expires})` : ""}` : null;
  return (
    <div class={`wp-banner ${conflict ? "error" : "info"} wp-al-banner`} data-testid={conflict ? "inv-al-conflict" : listed ? "inv-al" : "inv-al-none"}>
      <span style={{ flex: 1, minWidth: 0 }}>
        {listed ? <>{conflict && <span aria-hidden="true">{"\u26a0"} </span>}<b>{conflict ? AL_TEXT.conflict : AL_TEXT.badge}</b> by <span class="wp-mono">{by}</span>.{" "}
          {conflict ? `Shown, never hidden: ${conflictText(d.conflict)}.` : `${fmtNum(d.hidden)} ${d.hidden === 1 ? "anomaly is" : "anomalies are"} left out of verdicts and alerts.`} Scores are shown unchanged.</>
          : cur ? <>On the IP allow-list (<span class="wp-mono">{display(cur.net)}</span>){run?.readOnly ? ` \u00b7 ${AL_TEXT.readOnly}` : " \u00b7 no finding of it in this run"}.</>
            : <>Not on the IP allow-list.</>}
      </span>
      <AllowlistAction ip={ip} />
    </div>
  );
}

// ------------------------------------------------------------------ import preview

const DIFF_CAP = 200;

/** The import preview: counts, Added / Changed / Removed tables, errors and warnings per line */
export function ImportDialog({ src, onClose }) {
  const { api, alSet, toast } = useContext(Ctx);
  const [format, setFormat] = useState("auto");
  const [mode, setMode] = useState("merge");
  const [ack, setAck] = useState(false);
  // a new preview needs a new acknowledgement of its broad ranges
  useEffect(() => { setAck(false); }, [format, mode]);
  const [busy, setBusy] = useState(false);
  const args = () => ({ ...(src.data ? { data: src.data } : { text: src.text }), name: src.name || null, format: format === "auto" ? null : format, mode });
  const pv = useAsync(() => api.call("allowlistPreview", args()), [format, mode, src]);
  // while a new preview loads (format or mode changed) the old one is not shown or applied
  const p = pv.loading ? null : pv.data;
  const nErr = p ? p.errors.length + (p.errors_more || 0) : 0;
  const broad = p?.coverage?.broad || 0;
  const can = p && !nErr && p.diff && (!broad || ack) && !busy;
  const apply = async () => {
    setBusy(true);
    try {
      const r = await alSet(args());
      if (r?.saved) {
        const d = r.diff || {};
        toast(`IP allow-list: ${fmtNum(d.added?.length || 0)} added, ${fmtNum(d.changed?.length || 0)} changed${mode === "replace" ? `, ${fmtNum(d.removed?.length || 0)} removed` : ""}`, "info");
        onClose(true);
      } else if (r?.errors?.length) toast(`${r.errors[0].code}: ${r.errors[0].message}`, "error");
    } catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  const live = !p ? "Reading the file\u2026" : nErr ? `${fmtNum(nErr)} ${nErr === 1 ? "error" : "errors"}, Apply disabled` : `${fmtNum(p.entries)} entries, ready to apply`;
  return (
    <Modal title={<>Import IP allow-list{src.name ? <>: <span class="wp-mono">{src.name}</span></> : null}</>} onClose={() => onClose(false)} testid="al-import" wide>
      <div class="wp-row">
        <label class="wp-field">Format<select value={format} onChange={(e) => setFormat(e.target.value)} data-testid="al-import-format" aria-label="Format">
          <option value="auto">Auto ({p?.format || pv.data?.format || "detect"})</option><option value="csv">CSV</option><option value="txt">Text (one per line)</option><option value="json">JSON</option></select></label>
        <span class="wp-seg" role="group" aria-label="Merge or replace">
          <button type="button" aria-pressed={mode === "merge" ? "true" : "false"} onClick={() => setMode("merge")} data-testid="al-mode-merge">Merge</button>
          <button type="button" aria-pressed={mode === "replace" ? "true" : "false"} onClick={() => setMode("replace")} data-testid="al-mode-replace">Replace</button></span>
      </div>
      <p class="wp-small" aria-live="polite" data-testid="al-import-status">{live}</p>
      {pv.error && <div class="wp-banner error" role="alert">{pv.error.message}</div>}
      {p && <>
        {p.diff && <dl class="wp-kv wp-small" data-testid="al-import-counts">
          <dt>Added</dt><dd data-testid="al-n-added">{fmtNum(p.diff.added.length)}</dd>
          <dt>Changed</dt><dd data-testid="al-n-changed">{fmtNum(p.diff.changed.length)}</dd>
          {mode === "replace" && <><dt>Removed</dt><dd data-testid="al-n-removed">{fmtNum(p.diff.removed.length)}</dd></>}
          <dt>Unchanged</dt><dd data-testid="al-n-unchanged">{fmtNum(p.diff.unchanged.length)}</dd>
          <dt>Covers</dt><dd>{fmtNum(p.coverage.v4)} IPv4 {typeof p.coverage.v6 === "number" && p.coverage.v6 ? `and ${fmtNum(p.coverage.v6)} IPv6 ` : typeof p.coverage.v6 === "string" ? `and ${p.coverage.v6} IPv6 ` : ""}addresses</dd>
          <dt>List after</dt><dd>{fmtNum(p.result_count)} entries</dd>
        </dl>}
        {nErr > 0 && <IssueTable title="Errors" items={p.errors} more={p.errors_more} testid="al-errors" />}
        {p.warnings.length > 0 && <IssueTable title="Warnings" items={p.warnings} more={p.warnings_more} testid="al-warnings" />}
        {p.diff && p.diff.added.length > 0 && <EntryTable title="Added" items={p.diff.added} testid="al-added" />}
        {p.diff && p.diff.changed.length > 0 && <details class="wp-details" open><summary>Changed ({fmtNum(p.diff.changed.length)})</summary>
          <div class="wp-table-wrap" style={{ maxHeight: "200px" }}><table class="wp-table" data-testid="al-changed"><thead><tr><th scope="col">IP / range</th><th scope="col">Before</th><th scope="col">After</th></tr></thead>
            <tbody>{p.diff.changed.slice(0, DIFF_CAP).map((c) => <tr key={c.net}><td class="wp-mono">{display(c.net)}</td>
              <td class="wp-wrap">{c.before.reason || DASH}{c.before.expires ? ` (expires ${c.before.expires})` : ""}</td><td class="wp-wrap">{c.after.reason || DASH}{c.after.expires ? ` (expires ${c.after.expires})` : ""}</td></tr>)}</tbody></table></div></details>}
        {p.diff && mode === "replace" && p.diff.removed.length > 0 && <EntryTable title="Removed" items={p.diff.removed} testid="al-removed" />}
        {broad > 0 && !nErr && <label class="wp-check wp-small wp-warntext"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} data-testid="al-import-broad" />
          This file allow-lists {fmtNum(broad)} {broad === 1 ? "range" : "ranges"} wider than /24 (IPv4) or /64 (IPv6). I checked them.</label>}
        <p class="wp-small wp-muted" data-testid="al-import-runs">Applies to {fmtNum(p.runs)} open {p.runs === 1 ? "run" : "runs"}.</p>
      </>}
      <div class="wp-row" style={{ justifyContent: "flex-end" }}>
        <button class="wp-btn" type="button" onClick={() => onClose(false)}>Cancel</button>
        <button class="wp-btn primary" type="button" disabled={!can} onClick={apply} data-testid="al-import-apply">Apply{mode === "replace" ? " (replace)" : ""}</button>
      </div>
    </Modal>
  );
}

function IssueTable({ title, items, more, testid }) {
  return (
    <details class="wp-details" open><summary>{title} ({fmtNum(items.length + (more || 0))})</summary>
      <div class="wp-table-wrap" style={{ maxHeight: "200px" }}><table class="wp-table" data-testid={testid}>
        <thead><tr><th scope="col" class="num">Line</th><th scope="col">Item</th><th scope="col">Code</th><th scope="col">Message</th></tr></thead>
        <tbody>{items.map((e, i) => <tr key={i}><td class="num">{e.where || (e.line ? e.line : DASH)}</td><td class="wp-mono wp-wrap">{e.item || ""}</td><td class="wp-mono">{e.code}</td><td class="wp-wrap">{e.message}</td></tr>)}</tbody>
      </table></div>{more ? <p class="wp-small wp-muted">{fmtNum(more)} more not listed.</p> : null}</details>
  );
}

function EntryTable({ title, items, testid }) {
  return (
    <details class="wp-details" open={title !== "Unchanged"}><summary>{title} ({fmtNum(items.length)})</summary>
      <div class="wp-table-wrap" style={{ maxHeight: "200px" }}><table class="wp-table" data-testid={testid}>
        <thead><tr><th scope="col">IP / range</th><th scope="col">Reason</th><th scope="col">Expires</th></tr></thead>
        <tbody>{items.slice(0, DIFF_CAP).map((e) => <tr key={e.net}><td class="wp-mono">{display(e.net)}</td><td class="wp-wrap">{e.reason || DASH}</td><td>{e.expires || "never"}</td></tr>)}</tbody>
      </table></div>{items.length > DIFF_CAP ? <p class="wp-small wp-muted">First {DIFF_CAP} of {fmtNum(items.length)}.</p> : null}</details>
  );
}

/** A file picked or dropped for import: its bytes, cut past the 1 MiB limit (the parser refuses it) */
export async function importSource(file) {
  const size = Number(file.size) || 0;
  const buf = await (size > MAX_BYTES ? file.slice(0, MAX_BYTES + 1) : file).arrayBuffer();
  // a view, not the ArrayBuffer: the engine client transfers (detaches) ArrayBuffer arguments,
  // and the same bytes are sent again for each preview and for Apply
  return { name: String(file.name || "allowlist").slice(0, 200), data: new Uint8Array(buf) };
}

// ------------------------------------------------------------------ Settings card

const PAGE = 100;

/** Status of an entry: against the open run's window end, else today (labelled as such) */
export function entryStatus(e, windowEnd, now = Date.now()) {
  if (!e.expires) return { text: "active", expired: false };
  const x = expiresEpoch(e.expires);
  if (windowEnd !== null && windowEnd !== undefined) return x !== null && x < windowEnd ? { text: "expired for the open run", expired: true } : { text: "active", expired: false };
  return x !== null && x < now / 1000 ? { text: "expired (today)", expired: true } : { text: "active", expired: false };
}

export function AllowlistCard() {
  const { api, run, al, alGen, alSet, toast, investigate, alAsk } = useContext(Ctx);
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const [ip, setIp] = useState("");
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState(null);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [paste, setPaste] = useState(null);
  const [edit, setEdit] = useState(null);
  const [rm, setRm] = useState(null);
  const [clear, setClear] = useState(false);
  const fileRef = useRef(null);
  const pasteRef = useRef(null);
  const importRef = useRef(null);
  const info = useAsync(() => (run && api.can("allowlistInfo") ? api.q("allowlistInfo") : null), [run?.runId, alGen]);
  const ri = info.data;
  if (!api.has("allowlistGet")) return <Card title={AL_TEXT.name} sub={AL_TEXT.sub}><p class="wp-muted">Needs the browser engine.</p></Card>;
  const entries = al?.entries || [];
  const text = q.trim().toLowerCase();
  const shown = text ? entries.filter((e) => e.net.includes(text) || display(e.net).includes(text) || e.reason.toLowerCase().includes(text)) : entries;
  const pages = Math.max(1, Math.ceil(shown.length / PAGE));
  const pg = Math.min(page, pages - 1);
  const we = run?.window?.end && typeof run.window.end === "string" ? expiresEpoch(run.window.end.replace(/\.\d+Z$/, "Z")) : null;
  const reasonOf = new Map(entries.map((e) => [e.net, e.reason]));
  const hitOf = new Map((ri?.hits || []).map((h) => [h.net, h]));
  const confOf = new Map();
  for (const c of ri?.conflicts || []) confOf.set(c.net, (confOf.get(c.net) || 0) + 1);
  const chk = checkItem(ip);
  const canAdd = chk.code === null && reason.trim() && (!chk.broad || ack) && !busy && (expires === null || expiresEpoch(expires) !== null);
  const add = async () => {
    setBusy(true);
    try {
      const r = await alSet({ add: [{ ip: chk.net, reason: reason.trim(), expires, added: dayPlus(0) }] });
      if (r?.saved) { toast(`Allow-listed ${display(chk.net)}`, "info"); setIp(""); setReason(""); setAck(false); }
      else if (r?.errors?.length) toast(`${r.errors[0].code}: ${r.errors[0].message}`, "error");
    } catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  const exp = async (fmt, copy = false) => {
    try {
      const f = await api.call("allowlistExport", { format: fmt });
      if (copy) { const ok = await copyText(f.text); toast(ok ? "Copied the allow-list" : "Copy failed", ok ? "info" : "warn"); } else download(exportName(f.name), f.text, f.mime);
    } catch (e) { toast(e.message, "error"); }
  };
  const pick = async (e) => {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (f) alAsk({ kind: "import", src: await importSource(f) });
  };
  const differs = run?.readOnly && run.allowlist && run.allowlist.digest !== (al?.digest || null);
  return (
    <Card title={`${AL_TEXT.name} (${fmtNum(entries.length)})`} sub={AL_TEXT.sub} id="al-card">
      <div data-testid="al-card">
        {al?.storage === "memory" && <div class="wp-banner info">{AL_TEXT.memory}</div>}
        {al?.warning && <div class="wp-banner error">{al.warning}</div>}
        {differs && <div class="wp-banner info" data-testid="al-differs">Allow-list applied when this report was made (digest {run.allowlist.digest.slice(0, 8)}{"\u2026"}); your current list differs. {AL_TEXT.readOnly}</div>}
        {run?.readOnly && !run.allowlist && entries.length > 0 && <div class="wp-banner info">{AL_TEXT.readOnly}</div>}
        <div class="wp-row" style={{ marginBottom: "8px" }}>
          <button class="wp-btn" type="button" ref={importRef} onClick={() => fileRef.current?.click()} data-testid="al-import-btn">Import{"\u2026"}</button>
          <input ref={fileRef} type="file" accept=".csv,.txt,.json" style={{ display: "none" }} onChange={pick} aria-label="Allow-list file to import" data-testid="al-file" />
          <button class="wp-btn" type="button" ref={pasteRef} onClick={() => setPaste("")} data-testid="al-paste-btn">Paste{"\u2026"}</button>
          <span class="wp-small wp-muted">Export</span>
          <button class="wp-btn sm" type="button" onClick={() => exp("csv")} data-testid="al-export-csv">CSV</button>
          <button class="wp-btn sm" type="button" onClick={() => exp("txt")} data-testid="al-export-txt">Text</button>
          <button class="wp-btn sm" type="button" onClick={() => exp("json")} data-testid="al-export-json">JSON</button>
          <button class="wp-btn sm" type="button" onClick={() => exp("txt", true)} title="When downloads are blocked by policy">Copy to clipboard</button>
          <button class="wp-btn sm danger" type="button" disabled={!entries.length} onClick={() => setClear(true)} data-testid="al-clear">Clear all</button>
        </div>
        {paste !== null && <div class="wp-row" style={{ alignItems: "flex-end" }}>
          <label class="wp-field" style={{ flex: "1 1 320px" }}>Paste a list (CSV, one address per line, or JSON)<textarea rows={5} value={paste} onInput={(e) => setPaste(e.target.value)} data-testid="al-paste" /></label>
          <button class="wp-btn" type="button" disabled={!paste.trim()} onClick={() => { pasteRef.current?.focus(); alAsk({ kind: "import", src: { name: null, text: paste } }); setPaste(null); }} data-testid="al-paste-preview">Preview</button>
          <button class="wp-btn" type="button" onClick={() => setPaste(null)}>Cancel</button></div>}
        <h3>Add an address or range</h3>
        <div class="wp-row" style={{ alignItems: "flex-end" }}>
          <label class="wp-field">IP or CIDR<input class="wp-mono" value={ip} onInput={(e) => { setIp(e.target.value); setAck(false); }} aria-invalid={ip.trim() && chk.code ? "true" : "false"} aria-describedby="al-add-err" data-testid="al-add-ip" placeholder="203.0.113.7 or 198.51.100.0/24" /></label>
          <label class="wp-field" style={{ flex: "1 1 220px" }}>Reason (required)<input value={reason} maxLength={REASON_MAX} onInput={(e) => setReason(e.target.value)} data-testid="al-add-reason" /></label>
          <ExpiryField value={expires} onChange={setExpires} id="al-add" />
          <button class="wp-btn primary" type="button" disabled={!canAdd} onClick={add} data-testid="al-add-save">Add</button>
        </div>
        <div id="al-add-err" class="wp-small wp-warntext" aria-live="polite" data-testid="al-add-err">{ip.trim() && chk.code ? codeText(chk.code) : expires !== null && expiresEpoch(expires) === null ? codeText("expires") : ""}</div>
        {chk.broad && <label class="wp-check wp-small wp-warntext"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} data-testid="al-add-broad" />{codeText("broad")}: I want to allow-list this whole range.</label>}
        <div class="wp-row" style={{ margin: "10px 0 6px" }}>
          <input class="wp-input" type="search" placeholder="Filter address or reason" value={q} onInput={(e) => { setQ(e.target.value); setPage(0); }} aria-label="Filter the allow-list" style={{ flex: "1 1 220px" }} />
          {pages > 1 && <span class="wp-row" style={{ gap: "4px" }}><button class="wp-btn sm" type="button" disabled={pg === 0} onClick={() => setPage(pg - 1)}>Previous</button>
            <span class="wp-small">page {pg + 1} of {pages}</span><button class="wp-btn sm" type="button" disabled={pg >= pages - 1} onClick={() => setPage(pg + 1)}>Next</button></span>}
        </div>
        {entries.length ? <div class="wp-table-wrap" style={{ maxHeight: "420px" }}><table class="wp-table" data-testid="al-table" aria-label="IP allow-list">
          <thead><tr><th scope="col">IP / range</th><th scope="col">Reason</th><th scope="col">Expires</th><th scope="col">Status</th><th scope="col">Hits in the open run</th><th scope="col">Actions</th></tr></thead>
          <tbody>{shown.slice(pg * PAGE, pg * PAGE + PAGE).map((e) => {
            const st = entryStatus(e, we);
            const h = hitOf.get(e.net);
            const nc = confOf.get(e.net) || 0;
            return <tr key={e.net} data-net={e.net}>
              <td class="wp-mono">{display(e.net)}</td><td class="wp-wrap">{e.reason || <span class="wp-muted">no reason</span>}</td><td>{e.expires || "never"}</td>
              <td class={st.expired ? "wp-warntext" : ""}>{st.text}</td>
              <td>{run && !run.readOnly ? (h ? <>{fmtNum(h.ips)} addr {"\u00b7"} {fmtNum(h.anomalies)} {h.anomalies === 1 ? "anomaly" : "anomalies"}{nc ? <span class="wp-al-conf"> {"\u00b7"} {fmtNum(nc)} conflict</span> : null}</> : <span class="wp-muted">none</span>) : <span class="wp-muted">{DASH}</span>}</td>
              <td><span class="wp-row" style={{ gap: "4px", flexWrap: "nowrap" }}>
                <button class="wp-btn sm" type="button" aria-label={`Edit ${display(e.net)}`} onClick={() => setEdit(e)}>Edit</button>
                <button class="wp-btn sm danger" type="button" aria-label={`Remove ${display(e.net)}`} data-testid="al-row-remove" onClick={() => setRm(e)}>Remove</button></span></td>
            </tr>;
          })}</tbody></table></div>
          : <p class="wp-muted" data-testid="al-empty">The list is empty. Add an address, import a file (CSV, text or JSON) or use Allow-list this IP on Threat IPs or Investigate.</p>}
        {ri && ri.conflicts.length > 0 && <div style={{ marginTop: "8px" }} data-testid="al-card-conflicts"><h3>Conflicts in the open run</h3>
          <ul class="wp-small" style={{ margin: "0 0 0 18px", padding: 0 }}>{ri.conflicts.slice(0, 50).map((c) => <li key={c.ip}>
            <button class="wp-link wp-mono" type="button" onClick={() => investigate(c.ip)}>{c.ip}</button> ({display(c.net)}{reasonOf.get(c.net) ? <>: {reasonOf.get(c.net)}</> : null}): {conflictText(c.why)}</li>)}</ul></div>}
        <p class="wp-small wp-muted" style={{ marginTop: "8px" }}>
          Expiry is checked against the end of each run's window, not today. Different from Configuration's allow_cidrs (--allow-file), whose traffic is not analysed at all.
          Files: CSV with an ip (or cidr, address, net) column and optional reason and expires; text with one ITEM [expires=YYYY-MM-DD] [# reason] per line; or the JSON export. At most {fmtNum(al?.limits?.entries || 10000)} entries, 1 MiB.
        </p>
      </div>
      {edit && <AllowIpDialog ip={display(edit.net)} entry={edit} onClose={() => setEdit(null)} />}
      {rm && <RemoveDialog entry={rm} onClose={() => setRm(null)} />}
      {clear && <Modal title="Clear the IP allow-list" onClose={() => setClear(false)} testid="al-clear-dialog" returnTo={() => importRef.current}>
        <p>Remove all {fmtNum(entries.length)} entries? Every finding counts again in the open analyses. Export the list first if you may want it back.</p>
        <div class="wp-row" style={{ justifyContent: "flex-end" }}><button class="wp-btn" type="button" onClick={() => setClear(false)}>Cancel</button>
          <button class="wp-btn danger" type="button" data-testid="al-clear-confirm" onClick={async () => { try { const r = await alSet({ clear: true }); if (r?.saved) toast("The IP allow-list is empty", "info"); } catch (e) { toast(e.message, "error"); } setClear(false); }}>Clear all</button></div>
      </Modal>}
    </Card>
  );
}

export { CONFLICT_LABEL, Matcher };
