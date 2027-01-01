// Slice and sample planning (splunk/DESIGN.md section 7.4). Pure functions of the census and the
// settings, so the same inputs always give the same plan; the plan's blocks are the windows the
// Python side is given (`python -m webprint.ir run --baseline-window "a,b;c,d"`), which keeps a
// sampled baseline in parity.

export const HOUR = 3600;
export const DEFAULTS = Object.freeze({
  sliceRows: 1_000_000, minSlice: 300, maxSlice: 86_400,
  // live slices are smaller (O4, PERFORMANCE.md "Memory guard"): a slice's chunks are held as
  // bytes until it is done, so its size bounds the fetch buffer; rows after k, as sliceRows
  liveSliceRows: 100_000,
  // what one analyst browser holds (splunk/PERFORMANCE.md "Sizing"): the engine keeps a window
  // in memory and every worker of the tab shares one ~4 GB JavaScript heap; 20M rows crashed it
  budgetBaseline: 1_000_000, blockHours: 12, idleGap: 1800, seed: 0, rowsPerEvent: 1,
  extrasMaxSlice: 86_400,
  // the live limit (PERFORMANCE.md "Sizing" and "Memory guard"): above it a live window is
  // refused before any fetch unless the caller overrides; never sampled silently
  budgetLive: 750_000,
});

/** FNV-1a 32-bit of a string, as 8 hex digits. */
export function fnv1a(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

/** mulberry32: a small seeded PRNG (deterministic across engines). */
export function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// rows of the census inside [a, b) (hours counted pro rata at the edges)
function rowsIn(census, a, b, rpe) {
  let n = 0;
  for (const [t, c] of census) {
    const lo = Math.max(a, t), hi = Math.min(b, t + HOUR);
    if (hi > lo) n += c * (hi - lo) / HOUR;
  }
  return n * rpe;
}

function hourMap(census) {
  const m = new Map();
  for (const [t, c] of census) {
    const h = Math.floor(t / HOUR) * HOUR;
    m.set(h, (m.get(h) || 0) + c);
  }
  return m;
}

/**
 * Cut [earliest, latest) into windows of about `sliceRows` rows, on hour boundaries, never
 * longer than maxSlice; an hour holding more than sliceRows is cut into equal parts of at least
 * minSlice seconds. → [{window: [a, b], estRows}]
 */
export function sliceWindows(census, earliest, latest, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const hours = hourMap(census);
  const out = [];
  if (!(latest > earliest)) return out;
  let curA = null, curRows = 0;
  const flush = (b) => {
    if (curA !== null && b > curA) out.push({ window: [curA, b], estRows: Math.round(curRows) });
    curA = null; curRows = 0;
  };
  for (let h = Math.floor(earliest / HOUR) * HOUR; h < latest; h += HOUR) {
    const a = Math.max(h, earliest), b = Math.min(h + HOUR, latest);
    const rows = (hours.get(h) || 0) * o.rowsPerEvent * (b - a) / HOUR;
    if (rows > o.sliceRows) {
      flush(a);
      const k = Math.max(1, Math.min(Math.floor((b - a) / o.minSlice), Math.ceil(rows / o.sliceRows)));
      const step = (b - a) / k;
      for (let i = 0; i < k; i++) {
        const x = a + Math.round(i * step), y = i === k - 1 ? b : a + Math.round((i + 1) * step);
        out.push({ window: [x, y], estRows: Math.round(rows / k) });
      }
      continue;
    }
    if (curA !== null && (curRows + rows > o.sliceRows || b - curA > o.maxSlice)) flush(a);
    if (curA === null) curA = a;
    curRows += rows;
  }
  flush(latest);
  return out;
}

/**
 * Choose blocks when the window holds more than the budget: tiles of blockHours aligned to UTC,
 * grouped by stratum (weekday x half of the day), taken newest first one stratum at a time
 * (stratum order shuffled by the seed) while the budget allows; adjacent chosen tiles merge,
 * and a tile closer than idleGap to a chosen block (but not adjacent) is skipped, so no session
 * spans two blocks. → {blocks: [[a, b]], estRows, sampled}
 */
export function planBlocks(census, earliest, latest, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const total = rowsIn(census, earliest, latest, o.rowsPerEvent);
  const budget = o.budgetRows ?? Infinity;
  if (!(total > budget)) return { blocks: [[earliest, latest]], estRows: Math.round(total), sampled: false };
  const len = Math.max(HOUR, Math.round(o.blockHours * HOUR));
  const tiles = [];
  for (let t = Math.floor(earliest / len) * len; t < latest; t += len) {
    const a = Math.max(t, earliest), b = Math.min(t + len, latest);
    const rows = rowsIn(census, a, b, o.rowsPerEvent);
    const d = new Date(t * 1000);
    const stratum = d.getUTCDay() * 2 + (d.getUTCHours() < 12 ? 0 : 1);
    tiles.push({ a, b, rows, stratum });
  }
  const groups = new Map();
  for (const t of tiles) {
    if (!(t.rows > 0)) continue;
    if (!groups.has(t.stratum)) groups.set(t.stratum, []);
    groups.get(t.stratum).push(t);
  }
  for (const g of groups.values()) g.sort((x, y) => y.a - x.a);
  // strata: newest first, then a seeded shuffle that is the same for every round
  const strata = [...groups.keys()].sort((x, y) => groups.get(y)[0].a - groups.get(x)[0].a);
  const r = rng((o.seed >>> 0) ^ 0x9e3779b9);
  for (let i = strata.length - 1; i > 0; i--) {
    const j = Math.floor(r() * (i + 1));
    [strata[i], strata[j]] = [strata[j], strata[i]];
  }
  const chosen = [];
  let sum = 0;
  const conflicts = (t) => chosen.some((c) => {
    const gap = t.a >= c.b ? t.a - c.b : c.a - t.b;
    return gap > 0 && gap < o.idleGap;
  });
  const rounds = Math.max(0, ...[...groups.values()].map((g) => g.length));
  for (let k = 0; k < rounds; k++) {
    for (const s of strata) {
      const t = groups.get(s)[k];
      if (!t || sum + t.rows > budget || conflicts(t)) continue;
      chosen.push(t); sum += t.rows;
    }
  }
  if (!chosen.length && strata.length) {
    // nothing fits: the newest non-empty tile alone (over budget, reported as such)
    const t = strata.map((s) => groups.get(s)[0]).sort((x, y) => y.a - x.a)[0];
    chosen.push(t); sum += t.rows;
  }
  chosen.sort((x, y) => x.a - y.a);
  const blocks = [];
  for (const t of chosen) {
    const last = blocks[blocks.length - 1];
    if (last && last[1] === t.a) last[1] = t.b;
    else blocks.push([t.a, t.b]);
  }
  return { blocks, estRows: Math.round(sum), sampled: true, overBudget: sum > budget };
}

/**
 * The SlicePlan of section 7.1.
 *   req: {purpose, earliest, latest, budgetRows?, extras, target?: string[] (normalised CIDRs)}
 *   A target (splunk/DESIGN.md 22.7) is copied to the plan and to every web slice; extras
 *   slices are never targeted.
 *   ctx: {census, pad, sliceRows?, liveSliceRows?, blockHours?, idleGap?, seed?, rowsPerEvent?, source?}
 */
export function makePlan(req, ctx) {
  const purpose = req.purpose || "baseline";
  // sliceRows: the caller's, else liveSliceRows for a live window and sliceRows for a baseline
  const sliceRows = ctx?.sliceRows ?? (purpose === "live" ? (ctx?.liveSliceRows ?? DEFAULTS.liveSliceRows) : DEFAULTS.sliceRows);
  const o = { ...DEFAULTS, ...ctx, sliceRows };
  const budgetRows = req.budgetRows ?? (purpose === "baseline" ? o.budgetBaseline : Infinity);
  const earliest = Number(req.earliest), latest = Number(req.latest);
  if (!(latest > earliest)) throw new Error("plan: latest must be after earliest");
  const pad = Number(o.pad ?? 0);
  const census = o.census || [];
  const target = Array.isArray(req.target) && req.target.length ? [...req.target] : null;
  const sel = planBlocks(census, earliest, latest, { ...o, budgetRows });
  const slices = [];
  let estRows = 0;
  for (const [a, b] of sel.blocks) {
    if (o.edgePad) {
      // 0.1.8 (P4, design 4.5, R3): the pad only at the block's edges. The block's events
      // [a - pad, b + pad) are cut in consecutive, disjoint _time ranges (no event is fetched
      // twice); every slice keeps the rows whose record time is in the block [a, b). The kept
      // set is a single fetch of [a - pad, b + pad) with window [a, b): today's set whenever a
      // record lies within the pad of its event's _time, a superset otherwise.
      for (const w of sliceWindows(census, a - pad, b + pad, o)) {
        slices.push({ id: `web-${String(slices.length).padStart(5, "0")}`, kind: "web",
          earliest: w.window[0], latest: w.window[1], window: [a, b], estRows: w.estRows, edgePad: true,
          ...(target ? { target } : {}) });
      }
      estRows += rowsIn(census, a, b, o.rowsPerEvent);
      continue;
    }
    for (const w of sliceWindows(census, a, b, o)) {
      slices.push({ id: `web-${String(slices.length).padStart(5, "0")}`, kind: "web",
        earliest: w.window[0] - pad, latest: w.window[1] + pad, window: w.window, estRows: w.estRows,
        ...(target ? { target } : {}) });
      estRows += w.estRows;
    }
  }
  estRows = Math.round(estRows);
  if (req.extras) {
    let n = 0;
    for (const [a, b] of sel.blocks) {
      for (let x = a; x < b; x = Math.min(b, x + o.extrasMaxSlice)) {
        const y = Math.min(b, x + o.extrasMaxSlice);
        slices.push({ id: `extras-${String(n++).padStart(5, "0")}`, kind: "extras",
          earliest: x - pad, latest: y + pad, window: [x, y], estRows: 0 });
      }
    }
  }
  // rows fetched as text: the slices are padded on _time and the pad rows are dropped only when
  // parsed (the slice's own window), so the fetch holds more rows than the window (uniform rate)
  let fetchEstRows = 0;
  for (const sl of slices) {
    const w = sl.window[1] - sl.window[0];
    if (sl.kind === "web" && sl.edgePad) fetchEstRows += sl.estRows;
    else if (sl.kind === "web" && w > 0) fetchEstRows += sl.estRows * (sl.latest - sl.earliest) / w;
  }
  const key = JSON.stringify([purpose, earliest, latest, budgetRows === Infinity ? null : budgetRows,
    !!req.extras, pad, o.sliceRows, o.blockHours, o.idleGap, o.seed, o.rowsPerEvent, census, ...(o.edgePad ? ["edge"] : []),
    ...(target ? [target] : [])]);
  return {
    id: `${purpose}-${fnv1a(key)}`, purpose, window: [earliest, latest], pad, slices, estRows,
    sampled: sel.sampled, ...(sel.sampled ? { blocks: sel.blocks } : {}),
    ...(sel.overBudget ? { overBudget: true } : {}), source: o.source || null, ...(o.edgePad ? { edgePad: true } : {}),
    ...(target ? { target } : {}),
    // additive (the id and the slices do not depend on them): the rows per event used, the
    // padded fetch estimate and the live limit
    rowsPerEvent: o.rowsPerEvent, fetchEstRows: Math.round(fetchEstRows),
    ...(purpose === "live" && Number.isFinite(budgetRows) ? { budgetRows } : {}),
    ...limitOf(purpose, estRows, o),
  };
}

/** {limitRows, overLimit} of a live plan ({} for a baseline, which samples within its budget) */
function limitOf(purpose, rows, o) {
  if (purpose !== "live") return {};
  const limitRows = Number(o.limitRows ?? o.budgetLive);
  if (!(limitRows > 0)) return {};
  return { limitRows, overLimit: rows > limitRows };
}

/**
 * The rows a live plan brings into memory: its web rows, plus (a targeted plan, whose census
 * counts only the target's events) the extra-source rows, which are fetched whole. A full
 * window's census already counts every event, extras included.
 */
export function planLiveRows(plan) {
  if (!plan) return 0;
  const web = Number(plan.estRows) || 0;
  return Math.round(web + (plan.target && plan.target.length ? Number(plan.extrasEstRows) || 0 : 0));
}

/** Set the live limit fields from the plan's rows (after the extras census); returns the plan */
export function applyLimit(plan, o = {}) {
  if (!plan || plan.purpose !== "live") return plan;
  const limitRows = Number(o.limitRows ?? plan.limitRows ?? DEFAULTS.budgetLive);
  plan.limitRows = limitRows;
  plan.liveEstRows = planLiveRows(plan);
  plan.overLimit = plan.liveEstRows > limitRows;
  return plan;
}

/** The windows the Python side takes for the same plan (`--baseline-window`). */
export function planWindowsArg(plan) {
  return (plan.blocks || [plan.window]).map(([a, b]) => `${a},${b}`).join(";");
}

/**
 * After the first slice: rows per census event as measured, so the remaining estimates (and a
 * re-plan) account for Event Hub bodies holding many records.
 */
export function rowsPerEvent(sliceRows, sliceEvents) {
  if (!(sliceEvents > 0) || !(sliceRows >= 0)) return 1;
  return Math.max(0.01, sliceRows / sliceEvents);
}

/**
 * The part of [earliest, latest) whose census rows (x rowsPerEvent) stay within `maxRows`, on
 * whole hours: from "end" (the newest part: earliest moves later) or "start" (latest moves
 * earlier). → [a, b] or null when not even one hour fits. The memory guard's "Shorten" option.
 */
export function windowThatFits(census, earliest, latest, maxRows, { rowsPerEvent = 1, from = "end" } = {}) {
  if (!(latest > earliest) || !(maxRows > 0)) return null;
  const hours = hourMap(census || []);
  const rpe = Number(rowsPerEvent) > 0 ? Number(rowsPerEvent) : 1;
  const h0 = Math.floor(earliest / HOUR) * HOUR, h1 = Math.ceil(latest / HOUR) * HOUR;
  let sum = 0, best = null;
  if (from === "start") {
    for (let h = h0; h < h1; h += HOUR) {
      const a = Math.max(h, earliest), b = Math.min(h + HOUR, latest);
      sum += (hours.get(h) || 0) * rpe * (b - a) / HOUR;
      if (sum > maxRows) break;
      best = [earliest, b];
    }
  } else {
    for (let h = h1 - HOUR; h >= h0; h -= HOUR) {
      const a = Math.max(h, earliest), b = Math.min(h + HOUR, latest);
      sum += (hours.get(h) || 0) * rpe * (b - a) / HOUR;
      if (sum > maxRows) break;
      best = [a, latest];
    }
  }
  return best;
}

/**
 * Consecutive windows covering [earliest, latest), each holding at most `maxRows` census rows
 * (x rowsPerEvent), cut on whole hours: the memory guard's "Split into consecutive runs" option.
 * → [[a, b], ...] in time order, or null when one hour alone is over maxRows or more than
 * `maxParts` windows would be needed.
 */
export function splitWindows(census, earliest, latest, maxRows, { rowsPerEvent = 1, maxParts = 24 } = {}) {
  if (!(latest > earliest) || !(maxRows > 0)) return null;
  const hours = hourMap(census || []);
  const rpe = Number(rowsPerEvent) > 0 ? Number(rowsPerEvent) : 1;
  const out = [];
  let a = earliest, sum = 0;
  for (let h = Math.floor(earliest / HOUR) * HOUR; h < latest; h += HOUR) {
    const x = Math.max(h, earliest), y = Math.min(h + HOUR, latest);
    const rows = (hours.get(h) || 0) * rpe * (y - x) / HOUR;
    if (rows > maxRows) return null;
    if (sum + rows > maxRows && x > a) { out.push([a, x]); a = x; sum = 0; }
    sum += rows;
  }
  out.push([a, latest]);
  return out.length > maxParts ? null : out;
}
