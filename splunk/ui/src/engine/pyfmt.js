// Python number formatting (DESIGN.md 5.4): repr(float), round(x, n) and "{:.nf}" with
// round-half-even on the exact binary value (BigInt decimal expansion, never toFixed), "{:.0%}",
// "{:,}", int // and % with Python's signs.

const F64 = new Float64Array(1);
const U32 = new Uint32Array(F64.buffer);

/** [sign, mantissa BigInt, exponent] with |x| = m * 2^e (x finite). */
function decompose(x) {
  F64[0] = x;
  const lo = U32[0], hi = U32[1];
  const sign = hi >>> 31 ? -1 : 1;
  const ex = (hi >>> 20) & 0x7ff;
  let m = (BigInt(hi & 0xfffff) << 32n) | BigInt(lo);
  let e;
  if (ex === 0) e = -1074;
  else { m |= 1n << 52n; e = ex - 1075; }
  return [sign, m, e];
}

/** The decimal string of |x| rounded half-even to n fractional digits (n >= 0), with sign. */
export function fixed(x, n) {
  if (Number.isNaN(x)) return "nan";
  if (x === Infinity) return "inf";
  if (x === -Infinity) return "-inf";
  const [sign, m, e] = decompose(x);
  let q, k;   // value = q / 10^n after rounding
  if (e >= 0) {
    q = (m << BigInt(e)) * 10n ** BigInt(n);
  } else {
    k = -e;                                   // value = m * 5^k / 10^k
    const N = m * 5n ** BigInt(k);
    if (k <= n) q = N * 10n ** BigInt(n - k);
    else {
      const div = 10n ** BigInt(k - n);
      q = N / div;
      const r2 = (N % div) * 2n;
      if (r2 > div || (r2 === div && (q & 1n))) q += 1n;
    }
  }
  let s = q.toString();
  if (n > 0) {
    s = s.padStart(n + 1, "0");
    s = s.slice(0, s.length - n) + "." + s.slice(s.length - n);
  }
  return (sign < 0 ? "-" : "") + s;
}

/** Python round(x, n) for a float x and int n >= 0 (a float). */
export function pyRound(x, n = 0) {
  if (!Number.isFinite(x)) return x;
  if (n < 0) {
    const p = 10 ** -n;
    return pyRound(x / p, 0) * p;    // not used by the engine with n < 0
  }
  const v = Number(fixed(x, n));
  return v === 0 && (x < 0 || Object.is(x, -0)) ? -0 : v;
}

/** Python round(x) with no ndigits: the nearest int, ties to even. */
export function pyRoundInt(x) {
  const f = Math.floor(x);
  const d = x - f;
  if (d > 0.5) return f + 1;
  if (d < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

/** repr(float) / str(float): shortest round-trip digits, Python's layout. */
export function reprFloat(x) {
  if (Number.isNaN(x)) return "nan";
  if (x === Infinity) return "inf";
  if (x === -Infinity) return "-inf";
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const s = x.toExponential();               // shortest digits: "-1.2345e-7"
  const neg = s[0] === "-";
  const body = neg ? s.slice(1) : s;
  const ei = body.indexOf("e");
  const digits = body.slice(0, ei).replace(".", "");
  const exp = Number(body.slice(ei + 1));
  let out;
  if (exp >= -5 && exp < 16) {
    // Python repr: fixed notation when -4 <= exp10 < 16 (exp is the exponent of d.ddd)
    if (exp < -4) out = null;
    else if (exp < 0) out = "0." + "0".repeat(-exp - 1) + digits;
    else if (digits.length <= exp + 1) out = digits + "0".repeat(exp + 1 - digits.length) + ".0";
    else out = digits.slice(0, exp + 1) + "." + digits.slice(exp + 1);
  }
  if (out == null) {
    const mant = digits.length > 1 ? digits[0] + "." + digits.slice(1) : digits;
    const ae = Math.abs(exp);
    out = mant + "e" + (exp < 0 ? "-" : "+") + (ae < 10 ? "0" + ae : String(ae));
  }
  return neg ? "-" + out : out;
}

/** str() of a value as Python would print it, given whether a number is a float. */
export function pyStrNum(x, isFloat) {
  if (isFloat) return reprFloat(x);
  return typeof x === "bigint" ? x.toString() : String(x);
}

/** "{:.nf}" */
export const fmtF = (x, n) => fixed(x, n);
/** "{:.n%}" */
export const fmtPct = (x, n = 0) => fixed(x * 100, n) + "%";
/** "{:,}" of an int */
export function fmtThousands(n) {
  const s = String(Math.trunc(Math.abs(n)));
  const out = s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return n < 0 ? "-" + out : out;
}
/** "{:,.nf}" */
export function fmtThousandsF(x, n) {
  const s = fixed(Math.abs(x), n);
  const [i, f] = s.split(".");
  const out = i.replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (f !== undefined ? "." + f : "");
  return x < 0 ? "-" + out : out;
}

/** Python a // b and a % b for numbers. */
export const floordiv = (a, b) => Math.floor(a / b);
export function pymod(a, b) {
  const r = a % b;
  return r !== 0 && (r < 0) !== (b < 0) ? r + b : r;
}

/** "{:g}" (6 significant digits, Python's rules). */
export function fmtG(x, p = 6) {
  if (!Number.isFinite(x)) return Number.isNaN(x) ? "nan" : x > 0 ? "inf" : "-inf";
  if (x === 0) return Object.is(x, -0) ? "-0" : "0";
  const e = Number(x.toExponential(p - 1).split("e")[1]);
  if (e < -4 || e >= p) {
    let [m, ex] = x.toExponential(p - 1).split("e");
    if (m.includes(".")) m = m.replace(/0+$/, "").replace(/\.$/, "");
    const n = Number(ex);
    return m + "e" + (n < 0 ? "-" : "+") + String(Math.abs(n)).padStart(2, "0");
  }
  let s = fixed(x, Math.max(0, p - 1 - e));
  if (s.includes(".")) s = s.replace(/0+$/, "").replace(/\.$/, "");
  return s;
}

/** float.fromhex for the tables jsexport writes ('0x1.47ae147ae147bp-7', '-0x0.0p+0', 'inf'). */
export function fromHex(s) {
  if (s === "inf") return Infinity;
  if (s === "-inf") return -Infinity;
  if (s === "nan") return NaN;
  const m = /^(-?)0x([0-9a-f]+)(?:\.([0-9a-f]*))?p([+-]?\d+)$/i.exec(s);
  if (!m) throw new Error(`not a hex float: ${s}`);
  const frac = m[3] || "";
  const mant = Number(BigInt("0x" + m[2] + frac));
  let e = Number(m[4]) - 4 * frac.length;
  let v = mant;
  // scale in steps that stay exact (avoids 2**e overflow / underflow for extreme exponents)
  while (e > 1000) { v *= 2 ** 1000; e -= 1000; }
  while (e < -1000) { v *= 2 ** -1000; e += 1000; }
  v *= 2 ** e;
  return m[1] ? -v : v;
}

/**
 * Python 3.12+ sum() of floats: Neumaier-compensated (bltinmodule.c). The input is treated as
 * floats throughout; a run of pure Python ints sums exactly either way below 2**53.
 */
export function pySum(xs) {
  let f = 0.0, c = 0.0;
  for (const x of xs) {
    const t = f + x;
    if (Math.abs(f) >= Math.abs(x)) c += (f - t) + x;
    else c += (x - t) + f;
    f = t;
  }
  if (c && Number.isFinite(c)) f += c;
  return f;
}

/** math.fsum: the correctly rounded sum (Shewchuk partials, as CPython's mathmodule.c) */
export function fsum(xs) {
  const p = [];
  let special = 0.0, inf = 0.0;
  for (let x of xs) {
    x = Number(x);
    if (!Number.isFinite(x)) {
      if (Number.isNaN(x)) special = NaN;
      else inf += x;
      continue;
    }
    let i = 0;
    for (let j = 0; j < p.length; j++) {
      let y = p[j];
      if (Math.abs(x) < Math.abs(y)) { const t = x; x = y; y = t; }
      const hi = x + y;
      const lo = y - (hi - x);
      if (lo !== 0.0) p[i++] = lo;
      x = hi;
    }
    p.length = i;
    p.push(x);
  }
  if (Number.isNaN(special) || Number.isNaN(inf)) return NaN;
  if (inf !== 0.0) return inf;
  let n = p.length, hi = 0.0;
  if (n > 0) {
    hi = p[--n];
    let lo = 0.0;
    while (n > 0) {
      const x = hi;
      const y = p[--n];
      hi = x + y;
      const yr = hi - x;
      lo = y - yr;
      if (lo !== 0.0) break;
    }
    if (n > 0 && ((lo < 0.0 && p[n - 1] < 0.0) || (lo > 0.0 && p[n - 1] > 0.0))) {
      const y = lo * 2.0;
      const x = hi + y;
      const yr = x - hi;
      if (y === yr) hi = x;
    }
  }
  return hi;
}
