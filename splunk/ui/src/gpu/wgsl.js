// WGSL kernels (DESIGN.md 10.4), kept as JS strings so the same modules load bundled (esbuild)
// and unbundled (the test harness serves src/ directly).
//
// GPU scores are float32 sums in the row's column order and only nominate candidates; the
// CPU re-scores every candidate exactly (gpu/scorer.js), so results never depend on them.

// WGSL rejects a constant -inf, so "no score" is a finite sentinel far below any cosine.
export const SENTINEL = -3.0e38;
export const IS_NONE = (v) => v <= -1e38;
const NEG = "-3.0e38";

/** S[b][i] = sum over row i's non-zeros of Qd[b][col] * v (4 queries per invocation); -inf for
 * uniques without alive rows. Columns are packed two u16 per u32. */
export const SCORE_TILE = /* wgsl */ `
struct P { T: u32, B: u32, dim: u32, pad: u32 };
@group(0) @binding(0) var<uniform> p: P;
@group(0) @binding(1) var<storage, read> rowptr: array<u32>;
@group(0) @binding(2) var<storage, read> cols: array<u32>;
@group(0) @binding(3) var<storage, read> vals: array<f32>;
@group(0) @binding(4) var<storage, read> valid: array<u32>;
@group(0) @binding(5) var<storage, read> Qd: array<f32>;
@group(0) @binding(6) var<storage, read_write> S: array<f32>;

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let i = gid.x;
  if (i >= p.T) { return; }
  let b0 = gid.y * 4u;
  if (b0 >= p.B) { return; }
  let n = min(4u, p.B - b0);
  var s = vec4<f32>(0.0, 0.0, 0.0, 0.0);
  let lo = rowptr[i];
  let hi = rowptr[i + 1u];
  for (var q = lo; q < hi; q = q + 1u) {
    let w = cols[q >> 1u];
    let c = select(w & 0xffffu, w >> 16u, (q & 1u) == 1u);
    let v = vals[q];
    let base = b0 * p.dim + c;
    s.x = s.x + Qd[base] * v;
    if (n > 1u) { s.y = s.y + Qd[base + p.dim] * v; }
    if (n > 2u) { s.z = s.z + Qd[base + 2u * p.dim] * v; }
    if (n > 3u) { s.w = s.w + Qd[base + 3u * p.dim] * v; }
  }
  if (valid[i] == 0u) { s = vec4<f32>(${NEG}, ${NEG}, ${NEG}, ${NEG}); }
  S[b0 * p.T + i] = s.x;
  if (n > 1u) { S[(b0 + 1u) * p.T + i] = s.y; }
  if (n > 2u) { S[(b0 + 2u) * p.T + i] = s.z; }
  if (n > 3u) { S[(b0 + 3u) * p.T + i] = s.w; }
}`;

export const TOPK_THREADS = 128;
export const TOPK_PER_THREAD = 4;

/** Per query (one workgroup) and thread: the thread's 4 best (score, index) over a strided slice
 * of S[b]; the host merges them and knows that whatever a full list omits scores at most its
 * fourth value. */
export const TOPK = /* wgsl */ `
struct P { T: u32, B: u32, pad0: u32, pad1: u32 };
@group(0) @binding(0) var<uniform> p: P;
@group(0) @binding(1) var<storage, read> S: array<f32>;
@group(0) @binding(2) var<storage, read_write> outS: array<f32>;
@group(0) @binding(3) var<storage, read_write> outI: array<u32>;

@compute @workgroup_size(${TOPK_THREADS})
fn main(@builtin(workgroup_id) wg: vec3<u32>, @builtin(local_invocation_id) lid: vec3<u32>) {
  let b = wg.x;
  let t = lid.x;
  let neg = ${NEG};
  var bs = array<f32, ${TOPK_PER_THREAD}>(neg, neg, neg, neg);
  var bi = array<u32, ${TOPK_PER_THREAD}>(0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu);
  for (var i = t; i < p.T; i = i + ${TOPK_THREADS}u) {
    let s = S[b * p.T + i];
    if (s <= -1.0e38) { continue; }
    if (s > bs[${TOPK_PER_THREAD - 1}]) {
      var j = ${TOPK_PER_THREAD - 1}i;
      loop {
        if (j <= 0) { break; }
        if (!(s > bs[j - 1])) { break; }
        bs[j] = bs[j - 1];
        bi[j] = bi[j - 1];
        j = j - 1;
      }
      bs[j] = s;
      bi[j] = i;
    }
  }
  let o = (b * ${TOPK_THREADS}u + t) * ${TOPK_PER_THREAD}u;
  for (var j = 0u; j < ${TOPK_PER_THREAD}u; j = j + 1u) {
    outS[o + j] = bs[j];
    outI[o + j] = bi[j];
  }
}`;

/** Every (query, unique) with S >= lo goes to a candidate list (atomic counter; the host splits
 * the block when the list overflows). */
export const LINKS = /* wgsl */ `
struct P { T: u32, B: u32, cap: u32, lo: f32 };
@group(0) @binding(0) var<uniform> p: P;
@group(0) @binding(1) var<storage, read> S: array<f32>;
@group(0) @binding(2) var<storage, read_write> count: array<atomic<u32>>;
@group(0) @binding(3) var<storage, read_write> pairs: array<u32>;

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let i = gid.x;
  let b = gid.y;
  if (i >= p.T || b >= p.B) { return; }
  if (S[b * p.T + i] >= p.lo) {
    let k = atomicAdd(&count[0], 1u);
    if (k < p.cap) {
      pairs[2u * k] = b;
      pairs[2u * k + 1u] = i;
    }
  }
}`;
