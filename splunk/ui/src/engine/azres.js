// Azure resource ids of web records (DESIGN.md 25.5; the Python twins are parser._resource_id,
// parser.parse_resource_id and ipstats.resource_entry).
//
// The parser keeps the whole resourceId of every web record, lower-cased, in `resource_id`;
// `resource`, the last segment, is derived as before (resource(resourceId(x)) == resource(x)).
// An IR file of version 1 carries only the last segment: it reads as an id with no parts and
// every other result is the same.
//
// Values are untrusted text: capped at RID_MAX code points, never interpreted beyond the split
// below; the UI escapes them and links only ids that match `portalUrl`'s strict pattern.

import { lower, pyStrip } from "./pystr.js";

export const RID_MAX = 512;

/** Length in code points (Python len) */
const cpLen = (s) => {
  if (s.length <= RID_MAX) return s.length;      // UTF-16 units >= code points
  let n = 0;
  for (const _ of s) n++;
  return n;
};

/** parser._resource: the lower-case last segment of a resourceId */
export function lastSegment(rid) {
  if (!rid) return "";
  const s = rid.replace(/\/+$/, "");
  return lower(s.slice(s.lastIndexOf("/") + 1));
}

/** parser._resource_id: the whole resourceId lower-cased; its last segment when longer than
 * RID_MAX code points; "" when missing */
export function resourceId(rid) {
  if (!rid) return "";
  const low = lower(rid);
  return cpLen(low) <= RID_MAX ? low : lastSegment(rid);
}

/** parser.parse_resource_id: {subscription, resource_group, provider, name}, lower-cased, each
 * null when the id does not reach it well-formed. "/subscriptions/<s>/resourceGroups/<g>/
 * providers/<ns>/<type>/<name>[/...]" gives provider "<ns>/<type>" and the top-level name
 * (further segments, such as an App Service slot, are ignored). Never throws. */
export function parseResourceId(rid) {
  const out = { subscription: null, resource_group: null, provider: null, name: null };
  const s = typeof rid === "string" ? pyStrip(rid) : "";
  if (!s.startsWith("/") || cpLen(s) > RID_MAX) return out;
  const p = s.slice(1).replace(/\/+$/, "").split("/");
  if (p.length >= 2 && lower(p[0]) === "subscriptions" && p[1]) {
    out.subscription = lower(p[1]);
    if (p.length >= 4 && lower(p[2]) === "resourcegroups" && p[3]) {
      out.resource_group = lower(p[3]);
      if (p.length >= 8 && lower(p[4]) === "providers" && p[5] && p[6] && p[7]) {
        out.provider = lower(`${p[5]}/${p[6]}`);
        out.name = lower(p[7]);
      }
    }
  }
  return out;
}

const RES_PROVIDER = Object.freeze({
  "microsoft.cdn/profiles": "frontdoor",
  "microsoft.network/frontdoors": "frontdoor",
  "microsoft.network/frontdoorwebapplicationfirewallpolicies": "waf",
  "microsoft.apimanagement/service": "apim",
  "microsoft.network/applicationgateways": "appgateway",
  "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": "waf",
  "microsoft.web/sites": "appservice",
});
const RES_CAT = Object.freeze({ afd: "frontdoor", waf: "frontdoor", apim: "apim", app: "appservice",
  agw: "appgateway", agwf: "appgateway" });

/** The SessionAgg.resource_ids key of a request: "<cat>|<resourceId>", WAF-only requests under
 * "afd" (WAF log records carry the Front Door profile's id) */
export const ridKey = (category, rid) => (category === "waf" ? "afd" : category === "agwf" ? "agw" : category) + "|" + rid;

/** ipstats.resource_entry: "<cat>|<resourceId>" -> {id, type, subscription, resource_group,
 * provider, name}; type from the provider when it is a known one, else from the category */
export function resourceEntry(key) {
  const i = key.indexOf("|");
  const cat = i < 0 ? key : key.slice(0, i), rid = i < 0 ? "" : key.slice(i + 1);
  const p = parseResourceId(rid);
  const type = (p.provider !== null && Object.hasOwn(RES_PROVIDER, p.provider) ? RES_PROVIDER[p.provider] : "") ||
    (Object.hasOwn(RES_CAT, cat) ? RES_CAT[cat] : cat);
  return { id: rid, type, subscription: p.subscription, resource_group: p.resource_group, provider: p.provider,
    name: p.name };
}

const GUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const STRICT = new RegExp(`^/subscriptions/${GUID}/resourcegroups/[a-z0-9._()-]{1,90}/providers/` +
  "[a-z][a-z0-9]*(?:\\.[a-z][a-z0-9]*)+/[a-z][a-z0-9]*/[a-z0-9][a-z0-9._-]{0,259}$");

/** The Azure portal link of a resource id ("https://portal.azure.com/#resource<id>"), or null
 * unless the id is exactly /subscriptions/<guid>/resourcegroups/<name>/providers/<ns>/<type>/
 * <name> (case-insensitive, no further segments, no other characters). */
export function portalUrl(id) {
  if (typeof id !== "string" || id.length > RID_MAX) return null;
  const s = lower(id);
  if (!STRICT.test(s)) return null;
  return "https://portal.azure.com/#resource" + s.split("/").map(encodeURIComponent).join("/");
}
