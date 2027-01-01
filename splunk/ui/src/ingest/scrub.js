// Address scrubbing for every human text that carries Splunk text (0.1.8 design section 7, R25):
// progress details, warnings, errors and breadcrumbs never show an IP address. Splunk's own
// messages can name peers ("[idx-10.0.0.5] ..."), proxies answer with HTML pages, and a targeted
// search holds CIDRs, so any of them is passed through scrubText before it is shown or kept.

// IPv6: hex groups with at least two colons (compressed forms, IPv4-mapped tails, zone ids),
// optionally bracketed with a port. IPv4: four dotted octets, optionally with /prefix or :port.
const V6 = /\[?(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4})?(?:%[0-9A-Za-z._~-]+)?\]?(?::\d{1,5})?(?:\/\d{1,3})?/g;
// Bounded by digits and dots only (review F2), so an address glued to a name ("peer_10.0.0.5",
// "host10.0.0.5", "10.0.0.5_idx") is found too; longer dotted numbers are not addresses.
const V4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?(?::\d{1,5})?(?![\d]|\.\d)/g;
const CIDRMATCH = /cidrmatch\(\s*"[^"]*"/gi;
const TERM = /TERM\([^)]*\)/g;
const TAGS = /<[^>]{0,400}>/g;

/** a text with every IPv4 / IPv6 address, cidrmatch(...) and TERM(...) argument replaced; HTML
 * bodies reduced to their text and cut to `max` characters */
export function scrubText(s, { max = 160 } = {}) {
  if (s === null || s === undefined) return "";
  let t = String(s);
  const html = /<\s*(?:!doctype|html|head|body)\b/i.test(t);
  if (html) t = t.replace(TAGS, " ").replace(/\s+/g, " ").trim();
  t = t.replace(CIDRMATCH, 'cidrmatch("[address]"').replace(TERM, "TERM([address])");
  // IPv6 first (an IPv4-mapped tail is part of it); a match needs a hex digit or "::" so that
  // times ("12:30:05") are left alone
  t = t.replace(V6, (m) => (isV6(m) ? "[address]" : m));
  t = t.replace(V4, (m) => (validV4(m) ? "[address]" : m));
  if (html && t.length > max) t = t.slice(0, max) + "...";
  return t;
}

function validV4(m) {
  const parts = m.split(/[/:]/)[0].split(".");
  return parts.length === 4 && parts.every((p) => Number(p) <= 255);
}

function isV6(m) {
  const core = m.replace(/^\[/, "").replace(/\](?::\d+)?$/, "").replace(/\/\d+$/, "").replace(/%.*$/, "");
  if (!core.includes("::") && core.split(":").length < 3) return false;
  // a clock time (hh:mm:ss) or a plain number list: all groups decimal of at most 2 digits
  if (/^\d{1,2}(?::\d{1,2}){1,2}$/.test(core)) return false;
  const groups = core.split(":");
  if (!core.includes("::") && groups.length < 8 && !/\d+\.\d+\.\d+\.\d+$/.test(core)) {
    // without "::" a full address has 8 groups (or 6 plus an IPv4 tail)
    return false;
  }
  return groups.every((g) => g === "" || /^[0-9A-Fa-f]{1,4}$/.test(g) || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(g));
}

/** true when `s` still holds something that looks like an address (the privacy tests) */
export function hasAddress(s) {
  const t = String(s ?? "");
  for (const m of t.match(V4) || []) if (validV4(m)) return true;
  for (const m of t.match(V6) || []) if (isV6(m)) return true;
  return false;
}
