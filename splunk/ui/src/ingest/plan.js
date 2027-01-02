// Slice and sample planning (splunk/DESIGN.md section 7.4). Pure functions of the census and the
// settings, so the same inputs always give the same plan; the plan's blocks are the windows the
// Python side is given (`python -m webprint.ir run --baseline-window "a,b;c,d"`), which keeps a
// sampled baseline in parity.

import GEN_TABLES from "../engine/generated/tables.json" with { type: "json" };

export const HOUR = 3600;
/** webprint/budget.py constants (generated/tables.json "baseline_budget") */
export const BB = Object.freeze(GEN_TABLES.baseline_budget);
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
  let { chosen, sum } = pickTiles(groups, strata, budget, o.idleGap);
  // 0.1.8 (P4, design 4.4): less than half the budget fits in blockHours tiles: smaller tiles
  // from the ladder (down to 15 min), stopping at the first that fills half the budget and
  // keeping the fullest sample; never over the budget. When not even the smallest tile fits
  // there is no block (no sample: the caller refuses) instead of the newest tile over budget.
  let tileLen = len;
  for (const L of BB.tile_ladder_s.filter((x) => x < len && x >= BB.min_tile_s)) {
    if (chosen.length && sum >= 0.5 * budget) break;
    const g2 = tileGroups(census, earliest, latest, L, (a, b) => rowsIn(census, a, b, o.rowsPerEvent));
    const p2 = pickTiles(g2, strataOrder(g2, o.seed), budget, o.idleGap);
    if (p2.sum > sum) { chosen = p2.chosen; sum = p2.sum; tileLen = L; }
  }
  if (!chosen.length) return { blocks: [], estRows: 0, sampled: true, overBudget: false, refused: true, tileSeconds: tileLen };
  return { blocks: mergeTiles(chosen), estRows: Math.round(sum), sampled: true, overBudget: false, ...(tileLen !== len ? { tileSeconds: tileLen } : {}) };
}

/** round robin over the strata (newest tile of each first) while the budget allows; a tile closer
 * than idleGap to a chosen one (and not adjacent) is skipped, so no session spans two blocks */
function pickTiles(groups, strata, budget, idleGap) {
  const chosen = [];
  let sum = 0;
  const conflicts = (t) => chosen.some((c) => {
    const gap = t.a >= c.b ? t.a - c.b : c.a - t.b;
    return gap > 0 && gap < idleGap;
  });
  const rounds = Math.max(0, ...[...groups.values()].map((g) => g.length));
  for (let k = 0; k < rounds; k++) {
    for (const st of strata) {
      const t = groups.get(st)[k];
      const cost = t?.cost ?? t?.rows;
      if (!t || sum + cost > budget || conflicts(t)) continue;
      chosen.push(t); sum += cost;
    }
  }
  return { chosen, sum };
}

function mergeTiles(chosen) {
  const sorted = [...chosen].sort((x, y) => x.a - y.a);
  const blocks = [];
  for (const t of sorted) {
    const last = blocks[blocks.length - 1];
    if (last && last[1] === t.a) last[1] = t.b;
    else blocks.push([t.a, t.b]);
  }
  return blocks;
}

/** the UTC weekday x half-of-day stratum of a tile starting at t (14 strata; D8: UTC) */
export function stratumOf(t) {
  const d = new Date(t * 1000);
  return d.getUTCDay() * 2 + (d.getUTCHours() < 12 ? 0 : 1);
}

// tiles of `len` seconds aligned to UTC multiples, grouped by stratum, newest first; rowsOf(a, b)
// gives a tile's rows; `keep(t)` filters tiles (late data); a tile's rows; `costOf(a, b)` (default: its rows) what it costs the budget
function tileGroups(census, earliest, latest, len, rowsOf, keep = null, costOf = null) {
  const groups = new Map();
  for (let t = Math.floor(earliest / len) * len; t < latest; t += len) {
    const a = Math.max(t, earliest), b = Math.min(t + len, latest);
    const rows = rowsOf(a, b);
    if (!(rows > 0)) continue;
    const tile = { a, b, rows, cost: costOf ? costOf(a, b, rows) : rows, stratum: stratumOf(t) };
    if (keep && !keep(tile)) continue;
    if (!groups.has(tile.stratum)) groups.set(tile.stratum, []);
    groups.get(tile.stratum).push(tile);
  }
  for (const g of groups.values()) g.sort((x, y) => y.a - x.a);
  return groups;
}

// strata: newest first, then a seeded shuffle that is the same for every round
function strataOrder(groups, seed) {
  const strata = [...groups.keys()].sort((x, y) => groups.get(y)[0].a - groups.get(x)[0].a);
  const r = rng((seed >>> 0) ^ 0x9e3779b9);
  for (let i = strata.length - 1; i > 0; i--) {
    const j = Math.floor(r() * (i + 1));
    [strata[i], strata[j]] = [strata[j], strata[i]];
  }
  return strata;
}

// ---------------------------------------------------------------- the baseline budget (0.1.8)

/** The census rows model of a baseline plan (design 4.2, R2, R8): web rows (C - X) x k plus
 * extras rows X x kx per hour, pro rata at the edges; a sub-hour range is counted on the 900 s
 * census (`fine`, events of every kind) with each hour's mix of k and kx. → {rows(a, b),
 * events(a, b), fineOk} */
export function censusModel({ census = [], xcensus = [], fine = null, k = 1, kx = 1 } = {}) {
  const C = hourMap(census), X = hourMap(xcensus || []);
  const web = [], ext = [];
  for (const [h, c] of C) { const x = Math.min(c, X.get(h) || 0); web.push([h, c - x]); if (x > 0) ext.push([h, x]); }
  const F = fine && fine.length ? binMap(fine, BB.fine_census_s) : null;
  const mix = (h) => { const c = C.get(h) || 0; if (!(c > 0)) return k; const x = Math.min(c, X.get(h) || 0); return ((c - x) * k + x * kx) / c; };
  const hourly = (a, b) => rowsIn(web, a, b, k) + rowsIn(ext, a, b, kx);
  const fineRows = (a, b) => {
    let n = 0;
    for (const [t, c] of F) {
      const lo = Math.max(a, t), hi = Math.min(b, t + BB.fine_census_s);
      if (hi > lo) n += c * mix(Math.floor(t / HOUR) * HOUR) * (hi - lo) / BB.fine_census_s;
    }
    return n;
  };
  const fineEvents = (a, b) => {
    let n = 0;
    for (const [t, c] of F) { const lo = Math.max(a, t), hi = Math.min(b, t + BB.fine_census_s); if (hi > lo) n += c * (hi - lo) / BB.fine_census_s; }
    return n;
  };
  // whole-hour ranges use the hourly census; a range not on hour boundaries the fine one
  const onHours = (a, b) => a % HOUR === 0 && b % HOUR === 0;
  return {
    rows: (a, b) => (F && !onHours(a, b) ? fineRows(a, b) : hourly(a, b)),
    events: (a, b) => (F && !onHours(a, b) ? fineEvents(a, b) : rowsIn(census, a, b, 1)),
    webRows: (a, b) => rowsIn(web, a, b, k), extrasRows: (a, b) => rowsIn(ext, a, b, kx),
    fineOk: !!F,
  };
}

function binMap(bins, w) {
  const m = new Map();
  for (const [t, c] of bins) { const b = Math.floor(t / w) * w; m.set(b, (m.get(b) || 0) + c); }
  return [...m.entries()].sort((x, y) => x[0] - y[0]);
}

const bpOf = (part, whole) => (whole > 0 ? Math.floor((10000 * part) / whole) : 10000);

/**
 * Exact or sampled, and the blocks of a baseline window (design 4.3-4.6, R1, R8, R10-R12). Pure:
 * the same inputs give the same result (no Date.now, no Math.random).
 *   o: {census, xcensus, fine, rowsPerEvent (k), extrasPerEvent (kx), budgetRows, budgetSource
 *       ("default" | "user"), rowsMax, minBp, pushdown ("off" | "sampled" | "on"), pad, seed,
 *       idleGap, blockHours, now (epoch s, floored to the hour; null: no late-data rule)}
 * → {exact, blocks, rows (model rows in the blocks), totalRows, totalEvents, budget: {rows,
 *    source, max}, pushdown, sampling | null, refused | null, bestBp}
 */
export function planBaseline(earliest, latest, o = {}) {
  const k = Number(o.rowsPerEvent) > 0 ? Number(o.rowsPerEvent) : 1;
  const kx = Number(o.extrasPerEvent) > 0 ? Number(o.extrasPerEvent) : 1;
  const model = censusModel({ census: o.census || [], xcensus: o.xcensus || [], fine: o.fine || null, k, kx });
  const totalEvents = model.events(earliest, latest);
  const totalRows = Math.round(model.rows(earliest, latest));
  const rowsMax = Number(o.rowsMax) > 0 ? Math.floor(Number(o.rowsMax)) : BB.budget_default_rows;
  const minBp = Number.isInteger(o.minBp) && o.minBp >= 100 && o.minBp <= 10000 ? o.minBp : BB.min_pct_default * 100;
  const src0 = o.budgetSource === "user" && Number(o.budgetRows) > 0 ? "user" : "default";
  let B = Number(o.budgetRows) > 0 ? Math.floor(Number(o.budgetRows)) : BB.budget_default_rows;
  if (src0 === "default") B = Math.min(B, rowsMax);
  // 0.1.9 (D6): a sliced build's default sample target is min(rowsMax, SAMPLED_DEFAULT_ROWS); an
  // explicit Row budget is never changed
  if (src0 === "default" && o.cells !== false && totalRows > rowsMax) B = Math.min(rowsMax, Math.max(B, BB.sliced.sampled_default_rows));
  let source = src0;
  // 0.1.9 (D2): a baseline's default is the window clause on every cell
  const mode = BB.window_pushdown.includes(o.pushdown) ? o.pushdown : BB.sliced.window_pushdown_baseline_default;
  const base = { totalRows, totalEvents, rowsMax, minBp };
  const exact = (rows, budget) => ({ ...base, exact: true, blocks: [[earliest, latest]], rows, budget, pushdown: mode === "on",
    sampling: null, refused: null, bestBp: 10000 });
  // R1: a default budget never samples a window that fits in memory
  if (src0 === "default" && totalRows <= rowsMax) {
    if (totalRows > B) return exact(totalRows, { rows: totalRows, source: "raised", max: rowsMax });
    return exact(totalRows, { rows: B, source, max: rowsMax });
  }
  if (totalRows <= B) return exact(totalRows, { rows: B, source, max: rowsMax });
  const refuse = (code, facts, bestBp = 0) => ({ ...base, exact: false, blocks: [], rows: 0, budget: { rows: B, source, max: rowsMax }, pushdown: mode !== "off",
    sampling: null, refused: { code, facts: { totalRows, budgetRows: B, budgetSource: source, rowsMax, minBp, k, bestBp, ...facts } }, bestBp });
  if (minBp >= 10000) return refuse("sample_disabled", {});
  // D2: a default budget over a window that must be sampled rises just enough for the minimum
  if (src0 === "default") {
    const want = Math.min(rowsMax, Math.max(B, Math.ceil((totalRows * minBp) / 10000 / BB.fill)));
    if (want > B) { B = want; source = "raised"; }
  }
  const pushdown = mode !== "off";
  const padEff = pushdown ? 0 : Math.max(0, Number(o.pad) || 0);
  const maxTile = Math.max(HOUR, Math.round((o.blockHours ?? DEFAULTS.blockHours) * HOUR));
  // sub-hour tiles need the 900 s census (R8): without it the ladder stops at one hour
  const ladder = BB.tile_ladder_s.filter((L) => L <= maxTile && L >= BB.min_tile_s && (L + 2 * padEff) / L <= BB.fetch_ratio_max
    && (L >= HOUR || model.fineOk));
  const lateEnd = Number.isFinite(o.now) && o.now > 0 ? Math.floor(o.now / HOUR) * HOUR - BB.late_s : Infinity;
  const keep = (t) => t.b <= lateEnd;
  const idleGap = o.idleGap ?? DEFAULTS.idleGap;
  // the extra sources have no SPL window clause: a sampled block fetches their events of the
  // pad on each side too (makePlan, edge-padded extras slices), so a tile is charged them
  const xpad = o.extras ? Math.max(0, Number(o.pad) || 0) : 0;
  const xcost = xpad > 0 && (o.xcensus || []).length
    ? (a, b, rows) => rows + model.extrasRows(a - xpad, a) + model.extrasRows(b, b + xpad) : null;
  let best = null, bestBp = 0, smallestFits = false;
  const tryLadder = () => {
    best = null;
    for (const L of ladder) {
      const groups = tileGroups(o.census || [], earliest, latest, L, model.rows, keep, xcost);
      if (!groups.size) continue;
      if (L === ladder[ladder.length - 1]) smallestFits = [...groups.values()].some((g) => g.some((t) => t.cost <= B));
      const { chosen, sum } = pickTiles(groups, strataOrder(groups, o.seed ?? DEFAULTS.seed), B, idleGap);
      if (!chosen.length) continue;
      const events = chosen.reduce((n, t) => n + model.events(t.a, t.b), 0);
      const bp = bpOf(events, totalEvents);
      bestBp = Math.max(bestBp, bp);
      if (bp < minBp) continue;
      const cand = { L, chosen, sum, bp, covered: new Set(chosen.map((t) => t.stratum)).size, present: groups.size };
      if (!best || cand.covered > best.covered || (cand.covered === best.covered && (cand.L > best.L || (cand.L === best.L && cand.sum > best.sum)))) best = cand;
    }
  };
  tryLadder();
  if (!best && source !== "user" && B < rowsMax) {
    B = rowsMax; source = "raised";
    tryLadder();
  }
  if (!best) {
    if (ladder.length && !smallestFits && bpOf(B, totalRows) >= minBp) return refuse("no_tile_fits", { tileS: ladder[ladder.length - 1] }, bestBp);
    return refuse("sample_below_min", { maxBp: bpOf(B, totalRows) }, bestBp);
  }
  const blocks = mergeTiles(best.chosen);
  const rows = Math.round(best.chosen.reduce((n, t) => n + t.rows, 0));
  const sampling = { v: BB.sampling_v, method: "tiles", tile_s: best.L, blocks: blocks.map(([a, b]) => [a, b]), est_rows: rows,
    total_rows: totalRows, fraction_bp: best.bp, min_bp: minBp, strata: [best.covered, best.present], budget_rows: B };
  return { ...base, exact: false, blocks, rows, budget: { rows: B, source, max: rowsMax }, pushdown, sampling, refused: null, bestBp: best.bp };
}

/**
 * R12: the largest number of newest whole days (6 .. 1) of the window that plans (exact or
 * sampled at the minimum), from the same census and rules; null when none does.
 */
export function suggestDays(earliest, latest, o = {}) {
  const days = Math.floor((latest - earliest) / 86400);
  for (let n = Math.min(days, 7) - (latest - earliest === days * 86400 ? 1 : 0); n >= 1; n--) {
    const r = planBaseline(latest - n * 86400, latest, o);
    if (!r.refused) return n;
  }
  return null;
}

/**
 * 0.1.9 (design 6.2, 6.3, review R7, R28): the cells of a baseline's blocks. Every block is cut
 * at the UTC grid of CELL_S; a grid cell holds the pieces of the blocks inside it (one piece for
 * an exact plan, the tiles of a sampled one). A grid cell whose planned rows exceed CELL_ROWS_REF
 * is split into equal sub-cells of the largest SUBCELL_LADDER length whose busiest sub-cell fits
 * (sub-hour lengths only with the 900 s census): a function of the census alone, never of the
 * memory budget, so the kept set and the cells are the same on every device. Cells without
 * census are planned too (zero slices; they still run the carry step).
 * → [{i, s0, s1, pieces: [[p0, p1]...], estRows, sub: [L, n] | null, dayStart}]
 */
export function cellPlan(blocks, model, o = {}) {
  const S = BB.sliced.cell_s;
  const ref = o.cellRowsRef ?? BB.sliced.cell_rows_ref;
  const grid = new Map();
  for (const [a, b] of blocks) {
    for (let t = Math.floor(a / S) * S; t < b; t += S) {
      let g = grid.get(t);
      if (g === undefined) grid.set(t, g = []);
      g.push([Math.max(a, t), Math.min(b, t + S)]);
    }
  }
  const cells = [];
  const rowsOf = (ps) => ps.reduce((n, [x, y]) => n + model.rows(x, y), 0);
  const clip = (ps, x, y) => ps.map(([p, q]) => [Math.max(p, x), Math.min(q, y)]).filter(([p, q]) => q > p);
  for (const t of [...grid.keys()].sort((x, y) => x - y)) {
    const ps = grid.get(t);
    const rows = rowsOf(ps);
    let L = S;
    if (rows > ref) {
      const ladder = BB.sliced.subcell_ladder.filter((l) => l >= HOUR || model.fineOk);
      L = ladder[ladder.length - 1];
      for (const l of ladder) {
        let worst = 0;
        for (let x = t; x < t + S; x += l) worst = Math.max(worst, rowsOf(clip(ps, x, x + l)));
        if (worst <= ref) { L = l; break; }
      }
    }
    const n = S / L;
    for (let m = 0; m < n; m++) {
      const x = t + m * L, y = x + L;
      const pieces = clip(ps, x, y);
      if (!pieces.length) continue;
      cells.push({ i: cells.length, s0: pieces[0][0], s1: pieces[pieces.length - 1][1], pieces, estRows: Math.round(rowsOf(pieces)),
        sub: n > 1 ? [L, n] : null, dayStart: pieces[0][0] % 86400 === 0 });
    }
  }
  return cells;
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
  // 0.1.8: a baseline is planned within its budget (planBaseline: exact when it fits, else a
  // time-block sample at or above the minimum fraction, else refused before any fetch)
  let bl = null, sel, blOpts = null;
  if (purpose === "baseline") {
    const minPct = Number(req.minPct ?? o.minPct);
    blOpts = { ...o, budgetRows: req.budgetRows ?? null,
      budgetSource: req.budgetSource ?? (req.budgetRows !== null && req.budgetRows !== undefined ? "user" : "default"),
      rowsMax: req.rowsMax ?? o.rowsMax, minBp: minPct >= 1 && minPct <= 100 ? Math.round(minPct * 100) : undefined,
      pushdown: req.windowPushdown ?? o.windowPushdown, now: o.now ?? null };
    blOpts.extras = !!req.extras;
    bl = planBaseline(earliest, latest, blOpts);
    sel = bl.refused ? { blocks: [], sampled: true } : bl.exact ? { blocks: [[earliest, latest]], sampled: false } : { blocks: bl.blocks, sampled: true };
  } else sel = planBlocks(census, earliest, latest, { ...o, budgetRows });
  const pushdown = !!bl?.pushdown && !bl.refused;
  const xmodel = bl ? censusModel({ census, xcensus: o.xcensus || [], k: o.rowsPerEvent, kx: o.extrasPerEvent ?? 1 }) : null;
  const slices = [];
  let estRows = 0;
  // 0.1.9 (design 6.2, D1, D10): every Splunk baseline plan (edge-padded) is planned in cells
  const cells = bl && o.edgePad && o.cells !== false && !bl.refused
    ? cellPlan(sel.blocks, censusModel({ census, xcensus: o.xcensus || [], fine: o.fine || null, k: o.rowsPerEvent, kx: o.extrasPerEvent ?? 1 }), o) : null;
  let extrasEstRows = 0;
  if (cells) {
    const xc = o.xcensus || [];
    const kx = o.extrasPerEvent ?? 1;
    const xm = censusModel({ census, xcensus: xc, k: o.rowsPerEvent, kx });
    const sid = (i, kind, n) => `c${String(i).padStart(4, "0")}-${kind}-${String(n).padStart(3, "0")}`;
    for (const c of cells) {
      // the kept set (D1): a record whose time is in the piece and whose event _time is within
      // the pad of it; the piece's events [p0 - pad, p1 + pad) in disjoint _time slices
      let nw = 0, nx = 0;
      c.estWeb = 0; c.estX = 0;
      for (const [a, b] of c.pieces) {
        for (const w of sliceWindows(census, a - pad, b + pad, o)) {
          const er = pushdown ? Math.round(rowsIn(census, Math.max(a, w.window[0]), Math.min(b, w.window[1]), o.rowsPerEvent)) : w.estRows;
          slices.push({ id: sid(c.i, "web", nw++), kind: "web", earliest: w.window[0], latest: w.window[1], window: [a, b], cell: c.i,
            estRows: er, edgePad: true, ...(pushdown ? { pushdown: true } : {}) });
        }
        const r = rowsIn(census, a, b, o.rowsPerEvent);
        estRows += r; c.estWeb += r;
      }
      if (req.extras) {
        for (const [a, b] of c.pieces) {
          const lo = a - pad, hi = b + pad;
          const wins = xc.length ? sliceWindows(xc, lo, hi, { ...o, rowsPerEvent: kx, maxSlice: o.extrasMaxSlice }).map((w) => w.window) : [];
          if (!xc.length) for (let x = lo; x < hi; x = Math.min(hi, x + o.extrasMaxSlice)) wins.push([x, Math.min(hi, x + o.extrasMaxSlice)]);
          for (const [x, y] of wins) {
            const er = Math.round(xm.extrasRows(x, y));
            extrasEstRows += er; c.estX += er;
            slices.push({ id: sid(c.i, "extras", nx++), kind: "extras", earliest: x, latest: y, window: [a, b], cell: c.i, estRows: er, edgePad: true });
          }
        }
      }
      c.estWeb = Math.round(c.estWeb);
    }
  }
  for (const [a, b] of cells ? [] : sel.blocks) {
    if (o.edgePad) {
      // 0.1.8 (P4, design 4.5, R3): the pad only at the block's edges. The block's events
      // [a - pad, b + pad) are cut in consecutive, disjoint _time ranges (no event is fetched
      // twice); every slice keeps the rows whose record time is in the block [a, b). The kept
      // set is a single fetch of [a - pad, b + pad) with window [a, b): today's set whenever a
      // record lies within the pad of its event's _time, a superset otherwise.
      for (const w of sliceWindows(census, a - pad, b + pad, o)) {
        slices.push({ id: `web-${String(slices.length).padStart(5, "0")}`, kind: "web",
          earliest: w.window[0], latest: w.window[1], window: [a, b],
          // with the window clause a slice sends only its rows inside the block
          estRows: pushdown ? Math.round(rowsIn(census, Math.max(a, w.window[0]), Math.min(b, w.window[1]), o.rowsPerEvent)) : w.estRows, edgePad: true,
          ...(pushdown ? { pushdown: true } : {}), ...(target ? { target } : {}) });
      }
      estRows += rowsIn(census, a, b, o.rowsPerEvent);
      continue;
    }
    for (const w of sliceWindows(census, a, b, o)) {
      slices.push({ id: `web-${String(slices.length).padStart(5, "0")}`, kind: "web",
        earliest: w.window[0] - pad, latest: w.window[1] + pad, window: w.window, estRows: w.estRows,
        ...(pushdown ? { pushdown: true } : {}), ...(target ? { target } : {}) });
      estRows += w.estRows;
    }
  }
  estRows = Math.round(estRows);
  if (req.extras && !cells) {
    let n = 0;
    const xc = o.xcensus || [];
    const kx = o.extrasPerEvent ?? 1;
    for (const [a, b] of sel.blocks) {
      // 0.1.8 (design 4.5): a baseline's extras are cut by the extras census (as the web by its
      // census) when a day of them is more than a slice; otherwise today's day windows
      // A sampled baseline's blocks (o.edgePad) take the pad only at the block's edges, as its
      // web slices: [a - pad, b + pad) cut in consecutive, disjoint _time ranges, each keeping
      // the block [a, b), so no event is fetched twice; the estimate is the rows fetched.
      const edge = !!(o.edgePad && bl && !bl.exact);
      const lo = edge ? a - pad : a, hi = edge ? b + pad : b;
      const xs = bl && xc.length ? sliceWindows(xc, lo, hi, { ...o, rowsPerEvent: kx, maxSlice: o.extrasMaxSlice }) : null;
      const cut = xs && xs.some((w) => w.estRows > o.sliceRows) ? xs.map((w) => w.window) : null;
      const wins = cut || [];
      if (!cut) for (let x = lo; x < hi; x = Math.min(hi, x + o.extrasMaxSlice)) wins.push([x, Math.min(hi, x + o.extrasMaxSlice)]);
      for (const [x, y] of wins) {
        const er = xmodel ? Math.round(xmodel.extrasRows(x, y)) : 0;
        extrasEstRows += er;
        slices.push(edge ? { id: `extras-${String(n++).padStart(5, "0")}`, kind: "extras", earliest: x, latest: y, window: [a, b], estRows: er, edgePad: true }
          : { id: `extras-${String(n++).padStart(5, "0")}`, kind: "extras", earliest: x - pad, latest: y + pad, window: [x, y], estRows: er });
      }
    }
  }
  // rows fetched as text: the slices are padded on _time and the pad rows are dropped only when
  // parsed (the slice's own window), so the fetch holds more rows than the window (uniform rate)
  let fetchEstRows = 0;
  for (const sl of slices) {
    const w = sl.window[1] - sl.window[0];
    if (sl.kind === "web" && sl.pushdown) continue;            // counted per block below
    if (sl.kind === "web" && sl.edgePad) fetchEstRows += sl.estRows;
    else if (sl.kind === "web" && w > 0) fetchEstRows += sl.estRows * (sl.latest - sl.earliest) / w;
  }
  // with the SPL window clause the pad rows stay in Splunk: a block fetches about its own rows
  if (pushdown) for (const [a, b] of sel.blocks) fetchEstRows += rowsIn(census, a, b, o.rowsPerEvent);
  // the key of an exact plan is today's; a sampled or refused one adds its sampling inputs (R11)
  const samp = bl && !bl.exact ? ["tiles", bl.sampling?.tile_s ?? null, bl.minBp, pushdown, bl.budget.rows, o.now ?? null,
    o.extrasPerEvent ?? 1, xcOf(o.xcensus), o.fine || null] : [];
  const key = JSON.stringify([purpose, earliest, latest, budgetRows === Infinity ? null : budgetRows,
    !!req.extras, pad, o.sliceRows, o.blockHours, o.idleGap, o.seed, o.rowsPerEvent, census, ...(o.edgePad ? ["edge"] : []),
    ...(target ? [target] : []), ...samp, ...(cells ? [["cells", BB.sliced.cell_s, cells.filter((c) => c.sub).map((c) => [c.s0, c.sub[0]])]] : [])]);
  return {
    id: `${purpose}-${fnv1a(key)}`, purpose, window: [earliest, latest], pad, slices, estRows,
    sampled: sel.sampled, ...(sel.sampled ? { blocks: sel.blocks } : {}),
    ...(sel.overBudget ? { overBudget: true } : {}), ...(sel.refused ? { refused: { code: "no_tile_fits", text: "no time block of the window fits the row budget", facts: {} } } : {}),
    ...(sel.tileSeconds ? { tileSeconds: sel.tileSeconds } : {}),
    source: o.source || null, ...(o.edgePad ? { edgePad: true } : {}),
    ...(cells ? { cells, build: "sliced", cellS: BB.sliced.cell_s } : {}),
    ...(target ? { target } : {}),
    // additive (the id and the slices do not depend on them): the rows per event used, the
    // padded fetch estimate and the live limit
    rowsPerEvent: o.rowsPerEvent, fetchEstRows: Math.round(fetchEstRows),
    ...(purpose === "live" && Number.isFinite(budgetRows) ? { budgetRows } : {}),
    ...limitOf(purpose, estRows, o),
    // 0.1.8, baselines (design 3.1): the budget model of the plan
    ...(bl ? { totalRows: bl.totalRows, totalEvents: Math.round(bl.totalEvents), blockRows: bl.rows, extrasEstRows,
      extrasPerEvent: o.extrasPerEvent ?? 1, budget: bl.budget, minBp: bl.minBp, pushdown, sampling: bl.sampling ? { ...bl.sampling, pushdown } : null,
      refused: bl.refused ? { ...bl.refused, text: refusalText(bl.refused, { earliest, latest, o: blOpts }) } : null } : {}),
  };
}

const xcOf = (xc) => (Array.isArray(xc) && xc.length ? xc : null);
const fmtInt = (n) => Math.round(Number(n) || 0).toLocaleString("en-US");
const fmtPct = (bp) => `${Math.floor(bp / 100)}.${Math.floor((bp % 100) / 10)} %`;

/** The text of a refusal (design 4.6; facts filled in, numbers and fixed words only) */
export function refusalText(r, { earliest, latest, o = {} } = {}) {
  const f = r.facts || {};
  const k = Number(f.k) || 1;
  const kText = k !== 1 ? ` (${k} per event)` : "";
  if (r.code === "sample_disabled") return `Sampling is off (minimum 100 %), and this window holds about ${fmtInt(f.totalRows)} records${kText}, more than the Row budget of ${fmtInt(f.budgetRows)}.`;
  if (r.code === "no_tile_fits") return `Even the quietest ${Math.round((f.tileS || BB.min_tile_s) / 60)} minutes of this window hold more records than the Row budget of ${fmtInt(f.budgetRows)}.`;
  const days = Number.isFinite(earliest) && Number.isFinite(latest) && o.census ? suggestDays(earliest, latest, o) : null;
  r.facts.suggestDays = days;
  const cap = f.budgetSource === "user" ? `The Row budget is ${fmtInt(f.budgetRows)}` : `This tab holds at most ${fmtInt(f.rowsMax)}`;
  return `This window holds about ${fmtInt(f.totalRows)} records${kText}. ${cap}, which is ${fmtPct(f.maxBp ?? 0)} of them, ` +
    `and the best time-block sample is ${fmtPct(f.bestBp ?? 0)}, below the ${fmtPct(f.minBp)} minimum set in Settings.` +
    (days ? ` A window of the newest ${days} day${days === 1 ? "" : "s"} can be built.` : "");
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
