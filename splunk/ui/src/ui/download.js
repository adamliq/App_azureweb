// The only place the app creates an object URL: a download of bytes the user asked to save.
// The URL is never passed to a Worker, import() or a script element (check_package enforces it).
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
