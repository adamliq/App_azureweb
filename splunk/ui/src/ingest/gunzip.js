// gzip input for user files and demo files (splunk/DESIGN.md section 7.2).
//
// The primary path is the platform's DecompressionStream("gzip"). Chromium rejects a
// multi-member gzip file (several gzip members back to back, as `cat a.gz b.gz` or Python's
// gzip in append mode writes) with "Junk found after end of compressed data" once the first
// member ends. Then the stream is opened again from the start and fed to an injected
// fflate-compatible `Gunzip` (`new Gunzip((chunk, final) => ...)`, `.push(bytes, final)`), and
// the bytes the first pass already delivered are skipped, so the consumer sees one continuous,
// gap-free byte stream. fflate is not bundled by this module: the caller passes its Gunzip
// class (the app bundles fflate, section 21); without one the error is reported as is.

const JUNK = /junk|trailing|after end|multiple members|extra data/i;

export function isGzip(u8) {
  return !!u8 && u8.length >= 2 && u8[0] === 0x1f && u8[1] === 0x8b;
}

export function isJunkError(e) {
  return !!e && JUNK.test(String(e.message || e));
}

/**
 * A ReadableStream of the decompressed bytes of a gzip byte stream.
 *
 * @param {() => ReadableStream<Uint8Array>|Promise<ReadableStream<Uint8Array>>} open  opens the
 *   compressed stream from the start (called again for the fallback)
 * @param {{Gunzip?: Function, Decompression?: Function, signal?: AbortSignal}} opts
 */
export function gunzipStream(open, { Gunzip = null, Decompression = globalThis.DecompressionStream, signal } = {}) {
  let emitted = 0;           // bytes delivered downstream
  let reader = null;
  let mode = "native";
  let fb = null;             // fallback state: {src reader, queue, skip, done}

  async function startNative() {
    const src = await open();
    reader = src.pipeThrough(new Decompression("gzip"), { signal }).getReader();
  }

  async function startFallback() {
    mode = "fallback";
    try { reader?.cancel().catch(() => {}); } catch { /* already errored */ }
    const src = (await open()).getReader();
    const queue = [];
    let skip = emitted;
    let ended = false;
    const g = new Gunzip((chunk, final) => {
      if (chunk && chunk.length) {
        if (skip >= chunk.length) skip -= chunk.length;
        else { queue.push(skip ? chunk.subarray(skip) : chunk); skip = 0; }
      }
      if (final) ended = true;
    });
    fb = { src, queue, g, get ended() { return ended; }, srcDone: false };
  }

  return new ReadableStream({
    async start() { await startNative(); },
    async pull(ctl) {
      if (signal?.aborted) { ctl.error(signal.reason ?? new DOMException("aborted", "AbortError")); return; }
      if (mode === "native") {
        try {
          const { value, done } = await reader.read();
          if (done) { ctl.close(); return; }
          emitted += value.length;
          ctl.enqueue(value);
          return;
        } catch (e) {
          if (!isJunkError(e) || !Gunzip) { ctl.error(e); return; }
          await startFallback();
        }
      }
      // fallback: feed compressed bytes until something comes out
      for (;;) {
        if (fb.queue.length) {
          const c = fb.queue.shift();
          emitted += c.length;
          ctl.enqueue(c);
          return;
        }
        if (fb.srcDone) { ctl.close(); return; }
        const { value, done } = await fb.src.read();
        if (done) { fb.srcDone = true; fb.g.push(new Uint8Array(0), true); continue; }
        fb.g.push(value, false);
      }
    },
    cancel(reason) {
      try { reader?.cancel(reason).catch(() => {}); } catch { /* ignore */ }
      try { fb?.src.cancel(reason).catch(() => {}); } catch { /* ignore */ }
    },
  });
}

/**
 * Bytes of a source, decompressed when they start with the gzip magic (a file named .gz that a
 * server already decoded is passed through). `open` as in gunzipStream.
 */
export async function maybeGunzip(open, opts = {}) {
  const first = await open();
  const r = first.getReader();
  const head = await r.read();
  if (head.done) { r.releaseLock(); return new ReadableStream({ start(c) { c.close(); } }); }
  if (!isGzip(head.value)) {
    // replay the first chunk, then the rest of the same stream
    let sent = false;
    return new ReadableStream({
      async pull(ctl) {
        if (!sent) { sent = true; ctl.enqueue(head.value); return; }
        const { value, done } = await r.read();
        if (done) ctl.close(); else ctl.enqueue(value);
      },
      cancel(reason) { return r.cancel(reason); },
    });
  }
  // gzip: replay the first chunk into the decompressor on the first open, open afresh later
  let reused = false;
  const reopen = () => {
    if (reused) return open();
    reused = true;
    let sent = false;
    return new ReadableStream({
      async pull(ctl) {
        if (!sent) { sent = true; ctl.enqueue(head.value); return; }
        const { value, done } = await r.read();
        if (done) ctl.close(); else ctl.enqueue(value);
      },
      cancel(reason) { return r.cancel(reason); },
    });
  };
  return gunzipStream(reopen, opts);
}

/** Collect a stream (small inputs and tests); more than `max` bytes fail (O13: the census). */
export async function readAll(stream, { max = Infinity } = {}) {
  const r = stream.getReader();
  const parts = [];
  let n = 0;
  for (;;) {
    const { value, done } = await r.read();
    if (done) break;
    parts.push(value); n += value.length;
    if (n > max) {
      try { await r.cancel(); } catch { /* already closed */ }
      throw new Error(`a small search returned more than ${Math.round(max / 2 ** 20)} MB (expected a census or a probe): check the search macros`);
    }
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
