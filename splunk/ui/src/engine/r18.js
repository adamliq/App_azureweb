// wp-r18-v1 (webprint/rules/compile.py r18): the text encoding of the packaged CISA rule tables
// (engine/generated/cisa_<prefix>.json) and of tools/av_scan.mjs's pattern list. Per string:
// ROT13 on A-Z and a-z, ROT5 on 0-9, "." <-> "~", then reversed by code point (Python's
// s[::-1]). One code point to one and its own inverse. It keeps indicator values out of the
// shipped files in plaintext for antivirus heuristics; it is not a security control
// (splunk/APPINSPECT.md "AV / Defender hygiene"). A string map only: no dynamic code.
export const R18_ENCODING = "wp-r18-v1";

// the 64 ASCII characters that change, from literal alphabets (no character-code arithmetic)
const PLAIN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.~";
const SWAP = "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm5678901234~.";
const MAP = new Map([...PLAIN].map((c, i) => [c, SWAP[i]]));

/** wp-r18 of one string (its own inverse) */
export function r18(s) {
  const cps = Array.from(s);
  for (let i = 0; i < cps.length; i++) {
    const c = MAP.get(cps[i]);
    if (c !== undefined) cps[i] = c;
  }
  return cps.reverse().join("");
}

const walk = (o) => typeof o === "string" ? r18(o)
  : Array.isArray(o) ? o.map(walk)
  : o !== null && typeof o === "object" ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, walk(v)]))
  : o;

/** The compiled table of a wp-r18-v1 wrapper {encoding, prefix, digest, table}: every string
 * value decoded, keys unchanged, top-level keys sorted as the plaintext JSON has them. */
export function decodeTable(w) {
  if (!w || w.encoding !== R18_ENCODING) throw new Error(`unknown CISA table encoding ${w && w.encoding}`);
  const t = walk(w.table);
  t.prefix = w.prefix;
  t.digest = w.digest;
  const out = {};
  for (const k of Object.keys(t).sort()) out[k] = t[k];
  return out;
}

/** encode_table: the wrapper of a plaintext table (tests and tools) */
export function encodeTable(t) {
  const body = {};
  for (const k of Object.keys(t)) if (k !== "prefix" && k !== "digest") body[k] = t[k];
  return { encoding: R18_ENCODING, prefix: t.prefix, digest: t.digest, table: walk(body) };
}
