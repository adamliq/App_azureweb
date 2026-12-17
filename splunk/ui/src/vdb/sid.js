// store.derived_sid: f"{entity}@{datetime.fromtimestamp(start, tz=utc):%Y%m%dT%H%M%SZ}".
// CPython rounds the fraction to microseconds half-to-even before splitting the seconds
// (_PyTime_ObjectToTimeval with _PyTime_ROUND_HALF_EVEN), so 59.9999996 s formats as the next
// second; this reproduces it.

function roundHalfEven(x) {
  const r = Math.round(x);                       // half up
  return (r - x === 0.5 && r % 2 !== 0) ? r - 1 : r;
}

/** Whole UTC seconds of a timestamp after CPython's microsecond rounding. */
export function pySeconds(t) {
  let ip = Math.trunc(t);
  let us = roundHalfEven((t - ip) * 1e6);
  if (us >= 1e6) ip += 1;
  else if (us < 0) ip -= 1;
  return ip;
}

const p2 = (n) => (n < 10 ? "0" : "") + n;

export function stamp(t) {
  const d = new Date(pySeconds(t) * 1000);
  return `${d.getUTCFullYear()}${p2(d.getUTCMonth() + 1)}${p2(d.getUTCDate())}T` +
    `${p2(d.getUTCHours())}${p2(d.getUTCMinutes())}${p2(d.getUTCSeconds())}Z`;
}

const CACHE = new Map();
export function derivedSid(entity, start) {
  const key = entity + "\u0000" + start;
  let s = CACHE.get(key);
  if (s === undefined) {
    if (CACHE.size > 65536) CACHE.clear();
    s = `${entity}@${stamp(start)}`;
    CACHE.set(key, s);
  }
  return s;
}
