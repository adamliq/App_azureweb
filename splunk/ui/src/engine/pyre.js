// Python `re` (str patterns) in JS: Unicode classes as Python reads them, named groups,
// lastgroup, fullmatch. The engine's patterns are translated once at module load.
//
//   \d -> \p{Nd}; \w -> [\p{L}\p{N}_] (Python: str.isalnum() or "_"); \b and \B by lookaround
//   on that class; (?P<n>...) -> (?<n>...); (?P=n) -> \k<n>; inline (?i) -> flag i; flag u always.
// Python's . matches \r, U+2028 and U+2029 (JS's does not): it becomes [^\n].
// Python's $ also matches before a final "\n"; the engine never applies $ to text holding a
// newline (paths and user agents have control characters removed or are single-line), so $
// is kept as JS's.

const W = "\\p{L}\\p{N}_";
// Python's \s on str: the characters str.isspace() accepts (JS \s adds U+FEFF, lacks \x1c-\x1f, \x85)
const S = "\\t\\n\\x0b\\x0c\\r\\x1c-\\x20\\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";

/** Translate a Python pattern source to a JS source (for the "u" flag). */
export function translate(src, dotAll = false) {
  let out = "";
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") {
      const n = src[i + 1];
      i++;
      if (n === "d") out += inClass ? "\\p{Nd}" : "\\p{Nd}";
      else if (n === "D") out += inClass ? "\\P{Nd}" : "\\P{Nd}";
      else if (n === "w") out += inClass ? W : `[${W}]`;
      else if (n === "s") out += inClass ? S : `[${S}]`;
      else if (n === "S") {
        if (inClass) throw new Error("pyre: \\S inside a class is not supported");
        out += `[^${S}]`;
      }
      else if (n === "W") {
        if (inClass) throw new Error("pyre: \\W inside a class is not supported");
        out += `[^${W}]`;
      } else if (n === "b") out += inClass ? "\\x08" : `(?:(?<=[${W}])(?![${W}])|(?<![${W}])(?=[${W}]))`;
      else if (n === "B") out += `(?:(?<=[${W}])(?=[${W}])|(?<![${W}])(?![${W}]))`;
      else if (n === "A") out += "^";
      else if (n === "Z") out += "$";
      else if (/[A-Za-z0-9]/.test(n)) out += "\\" + n;
      else if ("^$\\.*+?()[]{}|/".includes(n)) out += "\\" + n;
      else if (n === "-") out += inClass ? "\\-" : "-";
      else out += n;            // identity escape of a char that needs none (\ , \:, \', \")
      continue;
    }
    if (inClass) {
      if (c === "]") inClass = false;
      else if (c === "[") { out += "\\["; continue; }
      out += c;
      continue;
    }
    if (c === "." && !dotAll) { out += "[^\\n]"; continue; }   // Python's . stops only at \n
    if (c === "[") {
      inClass = true;
      out += c;
      if (src[i + 1] === "^") { out += "^"; i++; }
      if (src[i + 1] === "]") { out += "\\]"; i++; }
      continue;
    }
    if (c === "(" && src[i + 1] === "?" && src[i + 2] === "P") {
      if (src[i + 3] === "<") { out += "(?<"; i += 3; continue; }
      if (src[i + 3] === "=") {
        const j = src.indexOf(")", i);
        out += `\\k<${src.slice(i + 4, j)}>`;
        i = j;
        continue;
      }
    }
    if (c === "{" && !/^\{\d*(,\d*)?\}/.test(src.slice(i))) { out += "\\{"; continue; }
    if (c === "}" && !/\{\d*(,\d*)?$/.test(out.slice(Math.max(0, out.lastIndexOf("{"))) + "")) { out += "\\}"; continue; }
    out += c;
  }
  return out;
}

/** new RegExp from a Python source; `flags` in Python letters ("i", "s"); inline global
 * flags at the start ("(?i)", "(?s)") are moved to JS flags. */
export function pyre(src, flags = "", extra = "") {
  let f = flags;
  const m = /^\(\?([aiLmsux]+)\)/.exec(src);
  if (m) { f += m[1]; src = src.slice(m[0].length); }
  let js = "u" + extra;
  if (f.includes("i")) js += "i";
  if (f.includes("s")) js += "s";
  if (f.includes("m")) js += "m";
  return new RegExp(translate(src, f.includes("s")), js);
}

/** A pattern for fullmatch: ^(?:src)$ */
export const pyFull = (src, flags = "") => pyre(`^(?:${src})$`, flags);

/** The name of the named group that took part in a match (Python's lastgroup for a top-level
 * alternation of named groups). */
export function lastgroup(m) {
  if (!m || !m.groups) return null;
  let best = null, bestIdx = -1;
  for (const [k, v] of Object.entries(m.groups)) {
    if (v !== undefined) {
      // the last group to close: for sibling alternatives only one is set
      const idx = m.indices ? m.indices.groups[k][1] : 0;
      if (best === null || idx >= bestIdx) { best = k; bestIdx = idx; }
    }
  }
  return best;
}

/** re.escape for a literal inside a pattern we translate */
export const escape = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
