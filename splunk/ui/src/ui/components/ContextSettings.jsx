// Settings > "Splunk context" (design ctx 11.3): the probe status table (ES, the notable macro
// plan, the ip_intel lookup variant and attributes, readable indexes and their retention),
// "Check now", every setting of section 8 (validated by the engine, stored per Splunk user), the
// blast-radius guard explained with the open run's rejected and dropped entries. Outside Splunk
// Web the card is read-only. Nothing here is a free text template: no link or SPL is typed.
import { useContext, useState } from "preact/hooks";
import { Ctx } from "../app.jsx";
import { Card, useAsync, ErrorNote } from "./basic.jsx";
import { fmtNum, fmtTime, DASH } from "../format.js";
import { ctxReason } from "../labels.js";

const BOOL = ["enabled", "notables", "risk", "threat_activity", "include_private", "ti_guard", "ti_xff", "targeted"];
const ENUM = { ti_mode: ["feed", "display", "off"], notable_mode: ["auto", "macro", "raw"] };
const NUM = { lookback_days: [1, 365], max_ips: [1, 2500], chunk: [50, 500], concurrency: [1, 3], cache_ttl_s: [0, 86400],
  ti_min_prefix_v4: [8, 32], ti_min_prefix_v6: [32, 128], ti_min_weight: [0, 100], ti_max_age_days: [0, 3650] };
const LIST = ["notable_fields", "risk_fields", "exclude_rules", "ti_derived_rules"];
export const CTX_SETTING_LABEL = {
  enabled: "Use Splunk context", ti_mode: "ip_intel (ES threat intel)", notables: "ES notables", risk: "ES risk index", threat_activity: "ES threat matches (threat_activity)",
  lookback_days: "Look-back (days)", notable_fields: "Notable address fields", risk_fields: "Risk address fields", exclude_rules: "Exclude rules (by name; * at the end only)",
  ti_derived_rules: "Threat intel rules (counted as coverage, not corroboration)", notable_mode: "Notable source", max_ips: "Most addresses looked up", chunk: "Addresses per search",
  concurrency: "Searches at once (shared with the IR searches)", cache_ttl_s: "Cache (seconds)", include_private: "Look up private addresses",
  ti_min_prefix_v4: "Smallest IPv4 range prefix fed", ti_min_prefix_v6: "Smallest IPv6 range prefix fed", ti_min_weight: "Lowest weight fed (no weight counts as 1)",
  ti_max_age_days: "Oldest entry fed (days, 0 = any age)", ti_guard: "Blast-radius guard", ti_xff: "Feed addresses seen only in X-Forwarded-For (capped)", targeted: "Targeted runs search the target only",
};
export const TI_MODE_LABEL = { feed: "feed WEB-031 (scored, guarded)", display: "show only (not scored)", off: "off" };

const yes = (b) => (b === null || b === undefined ? DASH : b ? "yes" : "no");

/** The probe status rows (pure, tested): [[label, value]] */
export function probeRows(p) {
  if (!p) return [];
  const lk = p.lookup;
  const src = (k) => { const s = p.sources?.[k]; return !s ? DASH : s.status === "ok" ? "readable" : `${DASH} ${ctxReason(s.reason)}`; };
  return [
    ["Checked", fmtTime(p.at)],
    ["Enterprise Security", p.es?.present ? `ES ${p.es.version || "?"}` : "not found or not visible"],
    ["Notable macro", p.macro ? `plan ${p.macro.plan}${p.macro.first ? ` (${p.macro.first.replace(/_/g, " ")})` : ""}${p.macro.names?.length ? `, chain ${p.macro.names.join(" \u2192 ")}` : ""}${p.macro.not_shared ? ", not shared with webprint" : ""}` : DASH],
    ["ip_intel", lk ? `variant ${p.variant} \u00b7 match_type ${lk.match_type || "none"} \u00b7 time_field ${lk.time_field || "none"} \u00b7 max_matches ${lk.max_matches ?? "unset"} \u00b7 filter ${yes(lk.filter)} \u00b7 in ${lk.acl_app || "?"} (${lk.acl_sharing || "?"})` : "not found or not readable"],
    ["ip_intel rows", src("ti") + (p.kv_bare_rows !== null && p.kv_bare_rows !== undefined ? ` \u00b7 ${fmtNum(p.kv_bare_rows)} single-address rows` : "")],
    ["index=notable", `${src("notables")}${p.retention?.notable ? ` \u00b7 from ${fmtTime(p.retention.notable)}` : ""}`],
    ["index=risk", `${src("risk")}${p.retention?.risk ? ` \u00b7 from ${fmtTime(p.retention.risk)}` : ""}`],
    ["index=threat_activity", src("threat_activity")],
  ];
}

const listText = (v) => (Array.isArray(v) ? v.join(", ") : "");
const parseList = (t) => String(t || "").split(",").map((x) => x.trim()).filter(Boolean);

export function ContextSettingsCard() {
  const { api, toast, run, ctxGen } = useContext(Ctx);
  const has = api.has("ctxSettings");
  const st = useAsync(() => (has ? api.call("ctxSettings") : null), [has, ctxGen]);
  const status = useAsync(() => (api.has("ctxStatus") ? api.call("ctxStatus", run && !run.readOnly ? { runId: run.runId } : {}) : null), [run?.runId, ctxGen]);
  const sum = useAsync(() => (run && api.can("ctxSummary") ? api.q("ctxSummary") : null), [run?.runId, ctxGen]);
  const [draft, setDraft] = useState(null);
  const [errors, setErrors] = useState(null);
  const [probe, setProbe] = useState(null);
  const [busy, setBusy] = useState(false);
  if (!has) return <Card title="Splunk context"><p class="wp-small wp-muted">Splunk context needs the browser engine.</p></Card>;
  const d = st.data;
  const inSplunk = !!d?.inSplunk;
  const cur = draft || d?.settings || null;
  const p = probe || status.data?.probe || null;
  const set = (k, v) => setDraft({ ...(cur || {}), [k]: v });
  const save = async () => {
    try {
      const r = await api.call("ctxSetSettings", { settings: cur });
      if (!r.saved) { setErrors(r.errors); toast("Some Splunk context settings were rejected", "warn"); return; }
      setErrors(null); setDraft(null); toast("Splunk context settings saved");
      for (const w of r.warnings || []) toast(w, "warn");
    } catch (e) { toast(e.message, "error"); }
  };
  const check = async () => {
    setBusy(true);
    try { const r = await api.call("ctxProbe", { force: true }); setProbe(r.probe); if (!r.probe) toast(ctxReason(r.reason || "not_splunk"), "warn"); }
    catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  };
  const ti = sum.data?.available ? sum.data.sources?.ti : null;
  const rej = ti?.rejected ? Object.entries(ti.rejected) : [];
  const dropped = ti?.guard?.dropped || [];
  return (
    <Card title="Splunk context" id="ctx-settings" sub="ES notables, ES risk and ES threat intel (ip_intel) per Threat IPs address, read with your own Splunk role in the webprint app. Off by default. Only ip_intel entries can feed WEB-031; notables and risk never change a verdict. Owner names are never stored.">
      <div data-testid="ctx-settings">
        <ErrorNote error={st.error} />
        {!inSplunk && <p class="wp-small wp-muted" data-testid="ctx-readonly">Outside Splunk Web this card is read-only: Splunk context needs the app running inside Splunk.</p>}
        <h3>Status</h3>
        {p ? <table class="wp-table wp-caps" data-testid="ctx-probe"><tbody>{probeRows(p).map(([k, v]) => <tr key={k}><td>{k}</td><td>{v}</td></tr>)}</tbody></table>
          : <p class="wp-small wp-muted" data-testid="ctx-probe-none">{d?.settings?.enabled ? "Not checked yet." : "Turned off: nothing is searched."}</p>}
        <div class="wp-row" style={{ margin: "6px 0 10px" }}>
          <button class="wp-btn" type="button" disabled={!inSplunk || busy} onClick={check} data-testid="ctx-check">Check now</button>
          {sum.data?.available && sum.data.sources?.notables?.effective_earliest ? <span class="wp-small wp-muted">Open run: notables from {fmtTime(sum.data.sources.notables.effective_earliest)}</span> : null}
        </div>
        {cur && <fieldset class="wp-ctx-form" disabled={!inSplunk} data-testid="ctx-form">
          <legend class="wp-sr-only">Splunk context settings</legend>
          {BOOL.map((k) => <label key={k} class="wp-field inline"><input type="checkbox" checked={!!cur[k]} onChange={(e) => set(k, e.target.checked)} data-testid={`ctx-set-${k}`} /> {CTX_SETTING_LABEL[k]}{errors?.[k] ? <span class="wp-err"> ({errors[k]})</span> : null}</label>)}
          {Object.entries(ENUM).map(([k, vals]) => <label key={k} class="wp-field"><span>{CTX_SETTING_LABEL[k]}{errors?.[k] ? <span class="wp-err"> ({errors[k]})</span> : null}</span>
            <select value={cur[k]} onChange={(e) => set(k, e.target.value)} data-testid={`ctx-set-${k}`}>{vals.map((v) => <option key={v} value={v}>{k === "ti_mode" ? TI_MODE_LABEL[v] : v}</option>)}</select></label>)}
          {Object.entries(NUM).map(([k, [lo, hi]]) => <label key={k} class="wp-field"><span>{CTX_SETTING_LABEL[k]} ({lo}{"\u2013"}{hi}){errors?.[k] ? <span class="wp-err"> ({errors[k]})</span> : null}</span>
            <input type="number" min={lo} max={hi} step="1" value={cur[k]} onInput={(e) => set(k, Number(e.target.value))} data-testid={`ctx-set-${k}`} /></label>)}
          {LIST.map((k) => <label key={k} class="wp-field"><span>{CTX_SETTING_LABEL[k]}{errors?.[k] ? <span class="wp-err"> ({errors[k]})</span> : null}</span>
            <input type="text" value={listText(cur[k])} onChange={(e) => set(k, parseList(e.target.value))} spellcheck={false} data-testid={`ctx-set-${k}`} /></label>)}
          <div class="wp-row" style={{ marginTop: "8px" }}>
            <button class="wp-btn primary" type="button" onClick={save} data-testid="ctx-save">Save</button>
            <button class="wp-btn" type="button" onClick={() => { setDraft({ ...d.defaults }); setErrors(null); }}>Defaults</button>
          </div>
        </fieldset>}
        {(d?.warnings || []).length > 0 && <ul class="wp-small">{d.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
        <h3>The threat intel guard</h3>
        <p class="wp-small" data-testid="ctx-guard-text">An ip_intel entry feeds WEB-031 only for this run, never a baseline, and only when it is global (not private, link-local or the Azure platform address), at least a /{cur?.ti_min_prefix_v4 ?? 16} (IPv4) or /{cur?.ti_min_prefix_v6 ?? 32} (IPv6), enabled, not expired, at weight {cur?.ti_min_weight ?? 1} or more, and an exact address match where it is a single address. With the guard on, a range that matches more than max(256, 1 %) of the window's addresses is not fed, and when the ranges together match 500 or more addresses and over 5 %, no range is fed.</p>
        {ti && <div class="wp-small" data-testid="ctx-guard-example">Open run: {rej.length ? `rejected ${rej.map(([k, n]) => `${k.replace(/_/g, " ")} ${fmtNum(n)}`).join(", ")}` : "no entry rejected"}
          {dropped.length ? `; not fed by the guard: ${dropped.map(([e, n]) => `${e} (${fmtNum(n)} addresses)`).join(", ")}` : ""}.</div>}
        <p class="wp-small wp-muted">The searches put the looked-up addresses in your Splunk search history and the _audit index. Stored here: rule names, titles, status labels, the owner class (unassigned, assigned, you), dispositions, event ids and ip_intel keys, descriptions and weights.</p>
      </div>
    </Card>
  );
}
