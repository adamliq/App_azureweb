// The only place the app creates an object URL: a download of bytes the user asked to save.
// The URL is never passed to a Worker, import() or a script element (check_package enforces it).
/**
 * The file name of an export (0.1.8 design 8.2, R27): every download goes through here. A CSV or
 * PNG of a run scored against a sampled baseline gets ".sampled-2.0pct" before its extension (the
 * CSV schema stays as it is); JSON, JSONL, KQL and state archives carry the fraction inside.
 *   sampling: the run's report.sampling ({baseline, live}), a bare sampling block, or null
 */
export function exportName(name, sampling = null) {
  const s = sampling && typeof sampling === "object" ? (Number.isFinite(Number(sampling.fraction_bp)) ? sampling : sampling.baseline) : null;
  const bp = Math.floor(Number(s?.fraction_bp));
  const m = /\.(csv|png)(\.gz)?$/i.exec(String(name));
  if (!m || !(bp > 0)) return name;
  const pct = `${Math.floor(bp / 100)}.${Math.floor((bp % 100) / 10)}pct`;
  if (String(name).includes(`.sampled-${pct}.`)) return name;
  return `${String(name).slice(0, m.index)}.sampled-${pct}${String(name).slice(m.index)}`;
}

export function download(name, data, mime = "application/octet-stream") {
  const blob = data instanceof Blob ? data : new Blob([data], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* not allowed here */ }
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  ta.remove();
  return ok;
}

/** gzip-aware text of a File / ArrayBuffer (DecompressionStream; the engine has a fallback). */
export async function readMaybeGzip(file) {
  const buf = new Uint8Array(file instanceof ArrayBuffer ? file : await file.arrayBuffer());
  if (buf[0] === 0x1f && buf[1] === 0x8b) {
    const ds = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
    return await new Response(ds).text();
  }
  return new TextDecoder().decode(buf);
}

/**
 * The report import size check (S6, splunk/PERFORMANCE.md "Memory guard"): an imported report is
 * parsed on the page thread, in the tab's shared heap, at about IMPORT_FACTOR times its text.
 * The text size of a gzip file is its ISIZE trailer (the size mod 2^32: a trailer smaller than
 * the file itself has wrapped, so the text is taken as 4 GB or more).
 */
export const IMPORT_MAX_TEXT = 400 * 2 ** 20;
export const IMPORT_FACTOR = 5;

/** {gz, textBytes} of a File or Blob, from its first two and last four bytes */
export async function importTextSize(file) {
  const size = Number(file.size) || 0;
  const head = new Uint8Array(await file.slice(0, 2).arrayBuffer());
  const gz = head[0] === 0x1f && head[1] === 0x8b;
  if (!gz || size < 18) return { gz, textBytes: size };
  const t = new DataView(await file.slice(size - 4, size).arrayBuffer());
  const isize = t.getUint32(0, true);
  return { gz, textBytes: isize < size ? 2 ** 32 : isize };
}

/** null when the report may be imported, else the reason (budgetBytes: what one tab may use) */
export function importRefusal(textBytes, budgetBytes, name = "the report") {
  const mb = (b) => `${Math.round(b / 2 ** 20).toLocaleString("en-US")} MB`;
  if (textBytes > IMPORT_MAX_TEXT) {
    return `${name} holds ${textBytes >= 2 ** 32 ? "4 GB or more" : mb(textBytes)} of JSON, more than the ${mb(IMPORT_MAX_TEXT)} a browser tab can open: open it with the CLI (python -m webprint.ir) or export a smaller window`;
  }
  if (Number(budgetBytes) > 0 && textBytes * IMPORT_FACTOR > budgetBytes) {
    return `${name} (${mb(textBytes)} of JSON) needs about ${mb(textBytes * IMPORT_FACTOR)} of memory to open, more than the ${mb(budgetBytes)} this tab can use (Settings > Memory budget)`;
  }
  return null;
}
