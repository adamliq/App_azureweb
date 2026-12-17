// Where is the page running? Inside Splunk Web (page template or classic dashboard) the /config
// script defines window.$C with the locale, user and splunkd proxy path. The demo sets
// window.WEBPRINT_SOURCE = "demo"; the local harness sets "files".
import { csrfFromCookie } from "../ingest/rest.js";

export function splunkEnv(scriptSrc, win = globalThis) {
  const C = win.$C || null;
  const loc = win.location || { pathname: "/", href: "http://localhost/", port: "" };
  const seg = loc.pathname.split("/").filter(Boolean);
  const locale = C?.LOCALE || (/^[a-z]{2}-[A-Z]{2}$/.test(seg[0] || "") ? seg[0] : "en-US");
  const root = C?.MRSPARKLE_ROOT_PATH || "";
  const splunkdPath = C?.SPLUNKD_PATH || `${root}/${locale}/splunkd/__raw`;
  const port = C?.MRSPARKLE_PORT_NUMBER || loc.port || "";
  const user = C?.USERNAME || "anonymous";
  const app = C?.APP || "webprint";
  const source = win.WEBPRINT_SOURCE || (C ? "splunk" : "files");
  const staticBase = win.WEBPRINT_STATIC_BASE || (scriptSrc ? scriptSrc.replace(/[^/]*$/, "") : `${root}/${locale}/static/app/webprint/pages/`);
  const doc = win.document;
  return {
    inSplunk: !!C, source, locale, root, port, user, app, staticBase,
    splunkdPath: new URL(splunkdPath, loc.href).href.replace(/\/$/, ""),
    csrf: doc ? csrfFromCookie(doc.cookie || "", port) : null,
    version: C?.VERSION_LABEL || null,
    /** A link that opens a search in this app (13.2 "Open raw events in Search"). */
    searchUrl: (spl, earliest, latest) => {
      const q = new URLSearchParams({ q: spl });
      if (earliest !== undefined) q.set("earliest", String(earliest));
      if (latest !== undefined) q.set("latest", String(latest));
      return `${root}/${locale}/app/${app}/search?${q}`;
    },
  };
}

/** The SPL that shows a session's raw events: the webprint base macro, the client and the hosts. */
export function rawEventsSpl(session) {
  const q = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const terms = [];
  const ent = String(session?.entity || "");
  const id = ent.replace(/^(ip|net|key|origin|user):/, "");
  if (ent.startsWith("ip:")) terms.push(q(id));
  else if (ent.startsWith("net:")) terms.push(q(id.replace(/\.0\/24$/, ".").replace(/::\/64$/, ":")));
  else if (id) terms.push(q(id.split("/").pop()));
  const hosts = [...new Set((session?.edges || []).map((e) => e.host).filter(Boolean))].slice(0, 5);
  if (hosts.length) terms.push(`(${hosts.map(q).join(" OR ")})`);
  return `\`webprint_base\` ${terms.join(" ")}`.trim();
}
