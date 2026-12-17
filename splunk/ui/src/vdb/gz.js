// gzip helpers over CompressionStream / DecompressionStream (browsers and Node 18+). The Python
// state's .gz files are compared after decompression (DESIGN.md 5.2), so the compressor's bytes
// need not match zlib's. State files are single-member (gzip.GzipFile with one write); the
// multi-member fallback for user-supplied IR files lives in ingest/ (fflate, builder A).

async function pump(stream, bytes) {
  const chunks = [];
  let n = 0;
  const reading = (async () => {
    const r = stream.readable.getReader();
    for (;;) {
      const { value, done } = await r.read();
      if (done) break;
      chunks.push(value); n += value.length;
    }
  })();
  const w = stream.writable.getWriter();
  // write/close reject when the readable side errors: surface the reader's error instead
  const writing = w.write(bytes).then(() => w.close());
  await Promise.all([reading, writing.catch(() => reading)]);
  const all = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) { all.set(c, o); o += c.length; }
  return all;
}

export function gzipBytes(bytes) { return pump(new CompressionStream("gzip"), bytes); }

export function gunzipBytes(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 18 || u8[0] !== 0x1f || u8[1] !== 0x8b) return Promise.reject(new Error("not gzip data"));
  return pump(new DecompressionStream("gzip"), u8);
}
