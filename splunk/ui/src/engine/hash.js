// The engine's stable hashes, bit for bit with Python: zlib.crc32, FNV-1a + fmix32
// (embed.token_hash), sketch.hash32, hashlib.sha1 / blake2b hex prefixes, all synchronous.
// Strings are encoded as UTF-8 with Python's "surrogatepass" (a lone surrogate becomes three
// bytes) or "replace" (U+FFFD) as each call site in Python does.

const TE = new TextEncoder();

/** UTF-8 bytes of s; lone surrogates as 3 bytes (surrogatepass) or "?" (Python's "replace"
 * error handler on encode writes "?"). */
export function utf8(s, errors = "surrogatepass") {
  let lone = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xe000) {
      if (c < 0xdc00 && i + 1 < s.length) {
        const d = s.charCodeAt(i + 1);
        if (d >= 0xdc00 && d < 0xe000) { i++; continue; }
      }
      lone = true;
      break;
    }
  }
  if (!lone) return TE.encode(s);
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let c = s.charCodeAt(i);
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d < 0xe000) {
        const cp = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
        i++;
        continue;
      }
    }
    if (c >= 0xd800 && c < 0xe000 && errors === "replace") { out.push(0x3f); continue; }
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(out);
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** zlib.crc32(bytes) */
export function crc32Bytes(b, crc = 0) {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < b.length; i++) c = CRC_TABLE[(c ^ b[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const CRC_CACHE = new Map();
/** parallel.crc: zlib.crc32(key.encode("utf-8", "surrogatepass")) */
export function crc(s) {
  // ASCII (almost every shuffle key: join keys are request ids, mostly unique): the code units
  // are the UTF-8 bytes, so no encoding and no cache (splunk/PERFORMANCE.md)
  let c = 0xffffffff;
  for (let i = 0; i < s.length; i++) {
    const u = s.charCodeAt(i);
    if (u > 0x7f) return crcCached(s);
    c = CRC_TABLE[(c ^ u) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function crcCached(s) {
  let v = CRC_CACHE.get(s);
  if (v === undefined) {
    v = crc32Bytes(utf8(s));
    if (CRC_CACHE.size > 262144) CRC_CACHE.clear();
    CRC_CACHE.set(s, v);
  }
  return v;
}

/** murmur3 fmix32 */
export function fmix32(h) {
  h >>>= 0;
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

/** embed.token_hash: FNV-1a 32 over UTF-8, then fmix32. */
export function tokenHash(s) {
  const b = utf8(s);
  let h = 0x811c9dc5;
  for (let i = 0; i < b.length; i++) {
    h ^= b[i];
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return fmix32(h);
}

/** assets.path_hash: fmix32(zlib.crc32(UTF-8)) (= hash32(s, 0)) without any cache: one call
 * per edge and session, the strings rarely repeat (DESIGN.md 27) */
export function pathHash(s) {
  let c = 0xffffffff;
  for (let i = 0; i < s.length; i++) {
    const u = s.charCodeAt(i);
    if (u > 0x7f) return fmix32(crc32Bytes(utf8(s)));
    c = CRC_TABLE[(c ^ u) & 0xff] ^ (c >>> 8);
  }
  return fmix32((c ^ 0xffffffff) >>> 0);
}

const H32 = new Map();
/** sketch.hash32(s, seed) */
export function hash32(s, seed = 0) {
  const k = seed ? s + "\u0000" + seed : s;
  let v = H32.get(k);
  if (v === undefined) {
    const mix = Number((BigInt(seed) * 0x9e3779b1n) & 0xffffffffn);
    v = fmix32((crc(s) ^ mix) >>> 0);
    if (H32.size > 262144) H32.clear();
    H32.set(k, v);
  }
  return v;
}

/** sketch.hash32_raw: hash32 without any memo (DESIGN.md 30, review R1): per-request strings
 * that must not be kept alive by a cache (the payload shape and raw-form class strings) */
export function hash32Raw(s, seed = 0) {
  const mix = Number((BigInt(seed) * 0x9e3779b1n) & 0xffffffffn);
  let c = 0xffffffff, ascii = true;
  for (let i = 0; i < s.length; i++) {
    const u = s.charCodeAt(i);
    if (u > 0x7f) { ascii = false; break; }
    c = CRC_TABLE[(c ^ u) & 0xff] ^ (c >>> 8);
  }
  const h = ascii ? (c ^ 0xffffffff) >>> 0 : crc32Bytes(utf8(s));
  return fmix32((h ^ mix) >>> 0);
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

const SHA_W = new Int32Array(80);
const HEX8 = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
const hex32 = (x) => HEX8[(x >>> 24) & 255] + HEX8[(x >>> 16) & 255] + HEX8[(x >>> 8) & 255] + HEX8[x & 255];
let shaBuf = new Uint8Array(256);

/** hashlib.sha1(bytes).hexdigest() (a reused message buffer and schedule: it runs per record) */
export function sha1Hex(bytes) {
  const ml = bytes.length;
  const nb = ((ml + 9 + 63) >> 6) << 6;
  if (shaBuf.length < nb) shaBuf = new Uint8Array(nb * 2);
  const m = shaBuf;
  m.set(bytes);
  m.fill(0, ml, nb);
  m[ml] = 0x80;
  const bits = ml * 8, hi = Math.floor(bits / 4294967296);
  m[nb - 8] = hi >>> 24; m[nb - 7] = hi >>> 16; m[nb - 6] = hi >>> 8; m[nb - 5] = hi;
  m[nb - 4] = bits >>> 24; m[nb - 3] = bits >>> 16; m[nb - 2] = bits >>> 8; m[nb - 1] = bits;
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = SHA_W;
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) { const j = o + 4 * i; w[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3]; }
    for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
  }
  return hex32(h0) + hex32(h1) + hex32(h2) + hex32(h3) + hex32(h4);
}

// ------------------------------------------------------------------------- BLAKE2b (RFC 7693)

const M64 = (1n << 64n) - 1n;
const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]];
const rotr = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;

/** hashlib.blake2b(bytes, digest_size=n).hexdigest() (no key, salt or person). */
export function blake2bHex(bytes, n = 64) {
  const h = IV.slice();
  h[0] ^= 0x01010000n ^ BigInt(n);
  const nb = Math.max(1, Math.ceil(bytes.length / 128));
  const v = new Array(16);
  const m = new Array(16);
  for (let blk = 0; blk < nb; blk++) {
    const last = blk === nb - 1;
    const chunk = new Uint8Array(128);
    chunk.set(bytes.subarray(blk * 128, Math.min(bytes.length, (blk + 1) * 128)));
    for (let i = 0; i < 16; i++) {
      let x = 0n;
      for (let j = 7; j >= 0; j--) x = (x << 8n) | BigInt(chunk[i * 8 + j]);
      m[i] = x;
    }
    const t = BigInt(last ? bytes.length : (blk + 1) * 128);
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = IV[i]; }
    v[12] ^= t & M64;
    v[13] ^= t >> 64n;
    if (last) v[14] ^= M64;
    const G = (a, b, c, d, x, y) => {
      v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr(v[d] ^ v[a], 32);
      v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 24);
      v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr(v[d] ^ v[a], 16);
      v[c] = (v[c] + v[d]) & M64; v[b] = rotr(v[b] ^ v[c], 63);
    };
    for (let r = 0; r < 12; r++) {
      const s = SIGMA[r % 10];
      G(0, 4, 8, 12, m[s[0]], m[s[1]]); G(1, 5, 9, 13, m[s[2]], m[s[3]]);
      G(2, 6, 10, 14, m[s[4]], m[s[5]]); G(3, 7, 11, 15, m[s[6]], m[s[7]]);
      G(0, 5, 10, 15, m[s[8]], m[s[9]]); G(1, 6, 11, 12, m[s[10]], m[s[11]]);
      G(2, 7, 8, 13, m[s[12]], m[s[13]]); G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 8; i++) for (let j = 0; j < 8; j++) out[i * 8 + j] = Number((h[i] >> BigInt(8 * j)) & 0xffn);
  return hex(out.subarray(0, n));
}

/** sha1 of a str (UTF-8) as hex */
export const sha1Str = (s, errors = "surrogatepass") => sha1Hex(utf8(s, errors));

// ------------------------------------------------------------------------- SHA-256 (FIPS 180-4)

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

/** hashlib.sha256(bytes).hexdigest(), synchronous (the Splunk context feed digest) */
export function sha256Hex(bytes) {
  const ml = bytes.length;
  const nb = ((ml + 9 + 63) >> 6) << 6;
  const m = new Uint8Array(nb);
  m.set(bytes);
  m[ml] = 0x80;
  const bits = ml * 8, hi = Math.floor(bits / 4294967296);
  m[nb - 8] = hi >>> 24; m[nb - 7] = hi >>> 16; m[nb - 6] = hi >>> 8; m[nb - 5] = hi;
  m[nb - 4] = bits >>> 24; m[nb - 3] = bits >>> 16; m[nb - 2] = bits >>> 8; m[nb - 1] = bits;
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const r = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) { const j = o + 4 * i; w[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3]; }
    for (let i = 16; i < 64; i++) {
      const s0 = r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (let i = 0; i < 64; i++) {
      const t1 = (k + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      k = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
  }
  return [...h].map((x) => x.toString(16).padStart(8, "0")).join("");
}

/** sha256 of a str (UTF-8, lone surrogates as surrogatepass) as hex */
export const sha256Str = (s) => sha256Hex(utf8(s));

/** Incremental SHA-256 (the same digest as sha256Hex over the concatenated bytes): update(bytes)
 * any number of times, then hex(). The streamed canonical export digests in the worker with it,
 * so the report text is never one string (splunk/PERFORMANCE.md "Memory guard", O1). */
export class Sha256 {
  constructor() {
    this.h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    this.w = new Uint32Array(64);
    this.buf = new Uint8Array(64);
    this.fill = 0;
    this.len = 0;               // bytes hashed so far
  }

  _block(m, o) {
    const h = this.h, w = this.w;
    const r = (x, n) => (x >>> n) | (x << (32 - n));
    for (let i = 0; i < 16; i++) { const j = o + 4 * i; w[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3]; }
    for (let i = 16; i < 64; i++) {
      const s0 = r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (let i = 0; i < 64; i++) {
      const t1 = (k + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      k = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
  }

  update(bytes) {
    let i = 0;
    const n = bytes.length;
    this.len += n;
    if (this.fill) {
      const t = Math.min(64 - this.fill, n);
      this.buf.set(bytes.subarray(0, t), this.fill);
      this.fill += t; i = t;
      if (this.fill < 64) return this;
      this._block(this.buf, 0); this.fill = 0;
    }
    for (; i + 64 <= n; i += 64) this._block(bytes, i);
    if (i < n) { this.buf.set(bytes.subarray(i), 0); this.fill = n - i; }
    return this;
  }

  hex() {
    const bits = this.len * 8, hi = Math.floor(bits / 4294967296);
    const pad = new Uint8Array(((this.fill + 9 + 63) >> 6) << 6);
    pad.set(this.buf.subarray(0, this.fill));
    pad[this.fill] = 0x80;
    const e = pad.length;
    pad[e - 8] = hi >>> 24; pad[e - 7] = hi >>> 16; pad[e - 6] = hi >>> 8; pad[e - 5] = hi;
    pad[e - 4] = bits >>> 24; pad[e - 3] = bits >>> 16; pad[e - 2] = bits >>> 8; pad[e - 1] = bits;
    for (let o = 0; o < e; o += 64) this._block(pad, o);
    return [...this.h].map((x) => x.toString(16).padStart(8, "0")).join("");
  }
}
