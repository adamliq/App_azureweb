// CISA rule indicators (design 5, 11.7): the "CISA IOC" badge, its legend, the indicator table of
// a session or an address, and the rule link. Strength reads in words and bar count, never colour
// alone (red strong, amber medium, grey weak); "@" marks an attributed address, a "shared" chip a
// shared egress, a dashed outline a claim only, a strike-through an authorized source (still
// shown). Indicator values are public IOCs from the rule table; they are rendered as text nodes
// (Preact escapes them), capped, never as markup.
import { fmtNum, fmtTime, plural, DASH } from "../format.js";
import { CISA_STRENGTH_LABEL, CISA_STRENGTH_NOTE, CISA_ROLE_LABEL, CISA_ROLE_NOTE, CISA_CLAIM_NOTE, cisaCategory, cisaClaimOnly, sourceLabel } from "../labels.js";
import { cisaRole } from "../model/cisa.js";

const STRENGTHS = ["strong", "medium", "weak"];
const VALUE_CAP = 120;
// C0, DEL and C1 controls, format characters (bidi overrides and isolates U+202A-202E /
// U+2066-2069, zero-width marks) and the line / paragraph separators: shown as escapes, so a
// value from an untrusted report file cannot reorder or hide the text around it
// eslint-disable-next-line no-control-regex
const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\p{Cf}]/gu;
const escChar = (c) => {
  const n = c.codePointAt(0);
  return n <= 0xff ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u${n.toString(16).padStart(4, "0")}`;
};
/** An indicator value (or any report text shown beside one) for display: control and format
 * characters made visible, capped. */
export const showValue = (v, n = VALUE_CAP) => {
  const t = String(v ?? "").replace(INVISIBLE, escChar);
  return t.length > n ? `${t.slice(0, n - 1)}\u2026` : t;
};
/** A report-supplied label (category, source key) with control and format characters visible. */
const safe = (v) => showValue(v, 200);

const ROLE_SUFFIX = { a: "connecting address", c: "claimed in a forwarded-for header" };
/** Indicator ids as text: "c261455:131 (connecting address), c261455:87 (claimed in a
 * forwarded-for header)", never the raw "@a" / "@c" suffixes. */
export function cisaIdsText(ids) {
  return (Array.isArray(ids) ? ids : []).map((x) => {
    const s = safe(x);
    const i = s.indexOf("@");
    if (i < 0) return s;
    const r = ROLE_SUFFIX[s.slice(i + 1)];
    return r ? `${s.slice(0, i)} (${r})` : s;
  }).join(", ");
}

/** The sources of report.cisa.indicators entries as names ("Key Vault, Entra sign-ins"): the
 * union over every entry, mapped through sourceLabel, in first-seen order. */
export function cisaSourcesText(list) {
  const seen = [];
  for (const x of Array.isArray(list) ? list : []) {
    for (const k of Object.keys(x?.by_source || {})) if (!seen.includes(k)) seen.push(k);
  }
  return seen.map((k) => safe(sourceLabel(k))).join(", ");
}

/** The categories of a cisa object as "user agent 140, string 140" (requests per category). */
export function cisaCatsText(c) {
  return Object.entries(c?.categories || {}).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .map(([k, n]) => `${safe(cisaCategory(k))} ${fmtNum(n)}`).join(", ");
}

/** The badge's full text (its title and accessible name). */
export function cisaTitle(c) {
  if (!c) return "";
  const s = STRENGTHS.includes(c.strength) ? c.strength : "weak";
  const role = cisaRole(c);
  const parts = [`CISA ARTEX indicator match, ${s}: ${CISA_STRENGTH_NOTE[s]}${cisaClaimOnly(c) ? ` (${CISA_CLAIM_NOTE})` : ""}.`];
  if (role) parts.push(`Address ${CISA_ROLE_LABEL[role]}: ${CISA_ROLE_NOTE[role]}.`);
  if (c.shared_egress && role !== "shared") parts.push(`Also a shared egress: ${CISA_ROLE_NOTE.shared}.`);
  if (c.authorized) parts.push("Authorized by the configuration (cisa_authorized): kept visible, scored as context only.");
  const cats = cisaCatsText(c);
  if (cats) parts.push(`Requests per category: ${cats}.`);
  const ids = Array.isArray(c.ids) ? c.ids : null;
  if (ids?.length) parts.push(`Indicators: ${cisaIdsText(ids)}${c.ids_more ? ` and ${fmtNum(c.ids_more)} more` : ""}.`);
  else if (c.n) parts.push(`${fmtNum(c.n)} indicator${c.n === 1 ? "" : "s"}.`);
  return parts.join(" ");
}

function Bars({ s }) {
  const n = s === "strong" ? 3 : s === "medium" ? 2 : 1;
  return (
    <svg class="bars" width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
      {[0, 1, 2].map((i) => <rect key={i} x={i * 3.5} y={7 - i * 3} width="2.6" height={3 + i * 3} rx="0.6" class={i < n ? "on" : "off"} />)}
    </svg>
  );
}

/**
 * The "CISA IOC" badge. c: a cisa object (anomaly, campaign, Threat IPs row or the compact row
 * form); compact drops the word "IOC" and shortens the shared-egress chip to "sh" (narrow table
 * cells: the title names it), showStrength adds the strength word.
 */
export function CisaBadge({ c, compact = false, showStrength = false }) {
  if (!c) return null;
  const s = STRENGTHS.includes(c.strength) ? c.strength : "weak";
  const role = cisaRole(c);
  const shared = role === "shared" || !!c.shared_egress;
  const claimedOnly = role === "claimed";
  const title = cisaTitle(c);
  return (
    <span class={`wp-cisa s-${s}${claimedOnly ? " claimed" : ""}${c.authorized ? " auth" : ""}`} title={title} aria-label={title} role="img" data-testid="cisa-badge" data-strength={s}>
      <Bars s={s} />
      <span class="t">{compact ? "CISA" : "CISA IOC"}</span>
      {showStrength && <span class="w">{CISA_STRENGTH_LABEL[s].toLowerCase()}</span>}
      {role === "attributed" && <span class="at" aria-hidden="true">@</span>}
      {shared && <span class="sh" aria-hidden="true">{compact ? "sh" : "shared"}</span>}
    </span>
  );
}

/** What the badge's marks mean (Threat IPs, Settings). */
export function CisaLegend() {
  const ex = (c, text) => <span class="k">{<CisaBadge c={c} compact />} {text}</span>;
  return (
    <div class="wp-legend wp-cisa-legend" data-testid="cisa-legend">
      {ex({ strength: "strong" }, "strong")}
      {ex({ strength: "medium" }, "medium")}
      {ex({ strength: "weak" }, "weak")}
      {ex({ strength: "strong", ip: "attributed" }, "@ the connecting address is listed")}
      {ex({ strength: "weak", ip: "shared" }, "sh: shared egress")}
      {ex({ strength: "weak", ip: "claimed" }, "dashed: claimed in a forwarded-for header only")}
      {ex({ strength: "medium", authorized: true }, "struck: authorized by the configuration")}
    </div>
  );
}

/** The CISA source of a rule table as a link (only github.com/cisagov URLs are linked). */
export function RuleLink({ t, children }) {
  if (!t) return null;
  const label = children || `Rule ${t.incident || t.prefix}`;
  return t.url
    ? <a class="wp-link" href={t.url} target="_blank" rel="noopener noreferrer" title={`${t.title || "CISA rule"} (${t.id}) at its CISA source`}>{label}</a>
    : <span title={t.id}>{label}</span>;
}

const conf = (c) => (c && typeof c === "object" ? `web ${c.web || DASH} \u00b7 host ${c.host || DASH}` : String(c || DASH));

/**
 * The indicator list: rows [{id, role, known, list, category, confidence, value, by_source,
 * sessions, ips, first, last, shared_egress}]; tables: rule refs for the id links. One block per
 * indicator (it fits the narrow session panel): id and category, the value, how it matched.
 */
export function IndicatorTable({ rows, tables = [], label = "CISA indicators", authorized = false }) {
  if (!rows?.length) return <div class="wp-small wp-muted">No indicator.</div>;
  const ref = (id) => tables.find((t) => t.prefix && id.startsWith(`${t.prefix}:`)) || tables[0] || null;
  return (
    <ul class="wp-cisa-ind" aria-label={label} data-testid="cisa-indicators">
      {rows.map((x) => {
        const t = ref(x.id);
        return (
          <li key={x.id}>
            <div class="h">
              {t?.url ? <a class="wp-link wp-mono" href={t.url} target="_blank" rel="noopener noreferrer" title={`${x.id}: ${t.title || "CISA rule"} ${t.incident || ""} (${t.id}), list ${x.list || DASH}; open the CISA source`}>{x.id}</a>
                : <span class="wp-mono">{x.id}</span>}
              {x.known !== false && <span class="wp-tag">{safe(cisaCategory(x.category))}</span>}
              {x.role === "attributed" && x.shared_egress
                ? <span class="wp-tag" data-testid="cisa-ind-shared" title={`The connecting address is a shared egress: ${CISA_ROLE_NOTE.shared}`}>shared egress (connecting)</span>
                : x.role === "attributed" ? <span class="wp-tag attack" title={CISA_ROLE_NOTE.attributed}>@ attributed</span>
                  : x.role === "claimed" ? <span class="wp-tag" title={CISA_ROLE_NOTE.claimed}>claimed</span> : <span class="wp-small wp-muted">text match</span>}
              {x.shared_egress && x.role !== "attributed" && <span class="wp-tag" data-testid="cisa-ind-shared" title={CISA_ROLE_NOTE.shared}>shared egress</span>}
              {authorized && <span class="wp-tag benign" title="cisa_authorized in the configuration">authorized</span>}
            </div>
            <code class="wp-mono wp-cisa-val" title={x.known === false ? "" : showValue(x.value, 512)}>{x.known === false ? "not in this report's indicator list" : showValue(x.value)}</code>
            {x.known !== false && <div class="wp-small wp-muted">
              list {x.list || DASH} {"\u00b7"} confidence {conf(x.confidence)}
              {x.by_source ? ` \u00b7 ${Object.entries(x.by_source).map(([k, n]) => `${safe(sourceLabel(k))} ${fmtNum(n)}`).join(", ")}` : ""}
              {x.sessions != null ? ` \u00b7 ${plural(x.sessions, "session")}, ${plural(x.ips, "IP")}` : ""}{x.first ? ` \u00b7 first ${fmtTime(x.first)}` : ""}
            </div>}
          </li>
        );
      })}
    </ul>
  );
}

/** The session panel's / campaign card's CISA section. info: ReportModel's cisaSession(). */
export function CisaSection({ info, title = "CISA ARTEX indicators" }) {
  if (!info) return null;
  const t = info.tables?.[0] || null;
  return (
    <div data-testid="cisa-section">
      <h3>{title}</h3>
      <div class="wp-row" style={{ marginBottom: "6px" }}>
        <CisaBadge c={info} showStrength />
        {info.clause && <span class="wp-tag" title="A rule clause (a combination of keywords) matched as a whole">{info.clause} clause</span>}
        {info.corroborated && <span class="wp-tag" title="The session's behaviour (patterns, campaign) agrees with the indicators">corroborated by behaviour</span>}
        {info.authorized && <span class="wp-tag benign" title="cisa_authorized in the configuration (a pentest, a scanner you run)">authorized</span>}
        {t && <span class="wp-small"><RuleLink t={t}>{`CISA ${t.incident || t.prefix}${t.tlp ? ` (TLP:${t.tlp})` : ""}`}</RuleLink></span>}
      </div>
      <p class="wp-small wp-muted" style={{ margin: "0 0 6px" }}>{CISA_STRENGTH_NOTE[info.strength] ? `${CISA_STRENGTH_LABEL[info.strength]}: ${CISA_STRENGTH_NOTE[info.strength]}.` : ""}
        {cisaClaimOnly(info) ? ` Client-written indicators only (${CISA_CLAIM_NOTE}): attack evidence, not AI attribution.` : ""}
        {" "}Requests per category: {cisaCatsText(info) || DASH}. Values are the rule's public indicators; the matched log text itself is not stored.</p>
      <IndicatorTable rows={info.indicators} tables={info.tables} authorized={info.authorized} />
      {info.more > 0 && <div class="wp-small wp-muted">{fmtNum(info.more)} more indicators are not listed.</div>}
    </div>
  );
}
