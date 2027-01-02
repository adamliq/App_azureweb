// Memory model of one Analyse in the browser (splunk/PERFORMANCE.md "Memory guard"). Pure
// functions of counts: no browser memory API decides anything (performance.memory is page-only
// and measureUserAgentSpecificMemory needs cross-origin isolation, which Splunk Web lacks).
//
// All isolates of a renderer (the engine worker, the pool workers, the page) share one pointer
// cage of about 4 GB; an out-of-memory in any of them kills the tab ("Aw, Snap") and cannot be
// caught, so every guard acts on an estimate before the work. The constants are calibrated in
// headless Chromium with bench/pipeline_bench.cjs (the files path, js rung, P = 3; MEM.version
// names the calibration in PERFORMANCE.md) and are deliberately on the high side.
//
// Nothing here enters a report, a state or a digest: an estimate only refuses or warns.

const MiB = 2 ** 20, GiB = 2 ** 30;

export const MEM = Object.freeze({
  version: 6,               // 6: 0.1.9 compact records (engine/compact.js: mapRow, liveRow recalibrated with the typed arrays
                            // counted) and the sliced baseline terms (estimateSliced: carryRow, closedKey, partialSession,
                            // finSession, xRow, episodeBytes, memPartialSession);
                            // 5: 0.1.8 the baseline model (estimateBaseline: held fetch bytes, state, post-build);
                            // 4: 0.1.7 traffic, payload-structure and marks state (design 0.1.7 section 9);
                            // 3: the reaction-to-failures state (react, partitions); 2: recalibrated after the Tier 2 fixes
                            // (O-EXP, O1, O2, O4, O5, O6'); version 1: 32 MiB, 1 900, 900
  fixed: 96 * MiB,          // the engine worker after boot and baseline+tune (modules, tables, the store's arenas, garbage)
  liveRow: 615,             // one live IR row at the detect peak (MAP output, JOIN, fingerprint), 525 B rows; v6: compact records
                            // (typed arrays counted), the largest per-row share measured (533 B, bench 1M) x 1.15 (v5: 1 200)
  refRowBytes: 525,         // the IR text width the constants were measured at (bench/gen_ir.sh rows)
  liveByte: 2,              // per IR text byte beyond refRowBytes (parsed values grow with the text)
  textByte: 1.15,           // fetched text held before parse (one-byte strings, chunk arrays)
  mapRow: 490,              // a parsed row while the fetched text is still held (MAP output so far); v6: 425 B measured at 3M
                            // (CDP heap + the compact typed arrays, 192 B a row) x 1.15 (v5: 600)
  session: 15_008,          // + 8 B (0.1.7: the packed S word sx and the compact results[].traffic columns)          // one live session in the kept report (detail: results, vectors, neighbours)
  sessionNoDetail: 8_000,   // the same without results
  baseSession: 2_500,       // one baseline session held in the state (store row, profile share)
  reduceSession: 11_500,    // v6: one baseline session's aggregate while a one-shot baseline (or a cell) reduces (the aggregates
                            // of the partitions done, before the state): 10.1 KB measured at 3M x 1.15
  learnSession: 2_500,      // the state's growth per learned session
  rowsPerSession: 30,       // live rows per session when no sessions are counted yet
  poolWorker: 8 * MiB,      // one pool worker's own heap (kernels, scratch)
  ipTlKey: 144,             // the Threat IPs time lapse fold per session (IpAcc tl: one packed Int32Array per address with
                            // 2+ keys, its headers included), held to the end of detect; measured worst case 135 B a session
                            // (2 sessions an address in 2 buckets), 107 B at 5, 79 B at 20, 58 B at 100 (PERFORMANCE.md)
  ipTlShare: 1,             // the share of sessions charged: all of them (the worst case assumes every address opens keys)
  react: 4_400,             // one open session's reaction state (xmetrics RAcc: two failure pools, the shape table, the
                            // route and follow rings), worst case: measured 4 218 B in Node with every ring full (the typed
                            // arrays' headers are most of it; the design's 1 200 B counted the buffers only); the batch
                            // sessionizer keeps one open session per REDUCE
                            // partition, so it is charged P times in fixed (review R14), not per session: a finished
                            // session keeps only its packed two words (lives rxl / rxh) and xm.react inside the aggregate
  traffic: 2_200,           // one open session's traffic state (xmetrics TAcc: UA table, ring, header sets, repeated
                            // names; SAcc: shapes, families, histogram, KMV), lazy, worst case; charged P times in fixed
                            // like react (one open session per REDUCE partition)
  marks: 6_000,             // one open session's marks (artex MAcc: <= 64 IDs, 16 name classes, 8 loot names), lazy,
                            // worst case; charged P times in fixed
  ipTraffic: 96,            // the per-address traffic roll-up (traffic SiteAcc ips: 8 UA hashes, 4 names), charged per
                            // session as the time-lapse fold is (worst case: every address has traffic state)
  siteKmv: 204_800,         // the site-wide distinct-UA sketch (128 x 4 B x at most 400 buckets), in fixed
  partitions: 64,           // P when the caller does not say (Config.partitions)
  cage: 3.2 * GiB,          // what the engine may use of the ~4 GB cage (the page and pool keep the rest)
  // 0.1.8 baseline model (estimateBaseline): the streaming collect holds at most holdBytes of
  // finished slices waiting for an earlier one plus one slice in flight per search job
  // (sliceHoldBytes, the job path's SLICE_HOLD_BYTES); ArrayBuffer chunks count (R24)
  holdBytes: 256 * MiB,
  sliceHoldBytes: 64 * MiB,
  postFactor: 2,            // settle() of the new state (popularity rebuilt) next to the state itself
  // 0.1.9 sliced baseline (estimateSliced; design 5.2, review R22/R23). Provisional values, each at
  // least its cited measurement x 1.15; stage C calibrates them on the sliced build
  carryRow: 1_200,          // a decoded carried p tuple with its record (P2: about 14k of 0.98M rows carried)
  carryShare: 0.02,         // the preflight's carried rows per planned row (the watchdog measures it per cell, R23)
  closedKey: 24,            // a closed t-key hash (8 B at a load factor of 0.5, x 1.5 for the doubling, R23)
  tGroupShare: 0.5,         // closed t keys per planned row when no census says
  partialSession: 1_500,    // the raw encode buffer of one emitted session (P2: 3.7 MB for 3 146), charged x 2 (buffer + gzip)
  finSession: 7_200,        // finalize + fingerprint + embed + store per session (P2: 706 MB at 113k sessions = 6.25 KB, x 1.15;
                            // R22). Stage C calibrates it on the sliced finalize: the one-shot's stages after REDUCE, which
                            // hold the whole AggRun, peak at 16-18 KB a session in Chromium (PERFORMANCE.md "Compact records")
  xRow: 1_200,              // one decoded extras item at finalize (x items of all cells, one partition at a time)
  episodeBytes: 2_000,      // one extras episode kept to the end (up to extras_max_events)
  memPartialSession: 2_048, // a gzip partial kept in memory per session (the memory store, D3)
  cells: 28,                // a 7-day window in 6 h cells, when the caller does not say
  cellSkew: 3,              // the largest cell against the mean (no census: rows x 3 / cells)
});

const num = (x, d = 0) => (Number.isFinite(Number(x)) && Number(x) >= 0 ? Number(x) : d);

/**
 * The peak and the retained bytes of one Analyse.
 *   liveRows: IR rows kept after parse (web and extras: the plan's live estimate)
 *   fetchRows: rows fetched as text (the pad rows included; default liveRows)
 *   bytesPerRow: IR text bytes per row (default MEM.refRowBytes; from the fetch once known)
 *   sessions: live sessions (default liveRows / rowsPerSession)
 *   baseSessions: sessions held by the baseline state (0 without one: cold)
 *   detail, learn, poolWorkers, retainedRunBytes (earlier runs kept), cold
 *   concurrency: fetch workers (v6: the held text is at most holdBytes + (concurrency - 1) x sliceHoldBytes)
 *   partitions: REDUCE partitions P (default MEM.partitions): P x MEM.react open reaction states in fixed
 * → {bytes (= peak), peak, retained, parts: {fixed, fetch, map, join, report, baseline, runs, pool, learn, iptl}, sessions}
 */
export function estimate({ liveRows = 0, fetchRows = null, bytesPerRow = null, sessions = null, baseSessions = 0,
  detail = true, learn = false, poolWorkers = 0, retainedRunBytes = 0, cold = false, partitions = null, concurrency = 2, m = MEM } = {}) {
  const rows = num(liveRows);
  const fetched = fetchRows === null || fetchRows === undefined ? rows : Math.max(num(fetchRows), 0);
  const bpr = bytesPerRow === null || bytesPerRow === undefined || !(Number(bytesPerRow) > 0) ? m.refRowBytes : Number(bytesPerRow);
  const sess = sessions === null || sessions === undefined ? Math.ceil(rows / m.rowsPerSession) : num(sessions);
  const perRow = m.liveRow + m.liveByte * Math.max(0, bpr - m.refRowBytes);
  const parts = {
    fixed: m.fixed + (m.siteKmv || 0) +
      (partitions === null || partitions === undefined ? m.partitions : num(partitions)) * (m.react + (m.traffic || 0) + (m.marks || 0)),
    // the fetched text, before parse; v6: bounded as the baseline's held text (the streaming
    // collect holds at most holdBytes plus a slice per other worker; the head slice streams;
    // a file is read in pieces), which v5 charged whole (PERFORMANCE.md O4 "now conservative")
    fetch: Math.min(fetched * bpr * m.textByte, m.holdBytes + (Math.max(1, num(concurrency, 2) || 2) - 1) * m.sliceHoldBytes),
    map: rows * m.mapRow,                              // the rows parsed while the text is still held
    join: rows * perRow,                               // the detect peak
    report: sess * (detail || cold ? m.session : m.sessionNoDetail),
    baseline: cold ? 0 : num(baseSessions) * m.baseSession,
    runs: num(retainedRunBytes),
    pool: num(poolWorkers) * m.poolWorker,
    learn: learn && !cold ? sess * m.learnSession : 0,
    iptl: sess * (m.ipTlKey * m.ipTlShare + (m.ipTraffic || 0)),   // the per-IP time lapse fold and traffic roll-up (detect only)
  };
  const held = parts.fixed + parts.baseline + parts.runs + parts.pool;
  const work = Math.max(parts.fetch + parts.map, parts.join + parts.report + parts.learn + parts.iptl);
  const peak = Math.round(held + work);
  const retained = Math.round(held + parts.report);
  for (const k of Object.keys(parts)) parts[k] = Math.round(parts[k]);
  return { bytes: peak, peak, retained, parts, sessions: sess, version: m.version };
}

/**
 * The peak of one baseline build (0.1.8 design 5.1, R22), bytes:
 *   fixed + current + max(held + map, join + state, post)
 *   held    the fetched text waiting to be parsed: min(fetchRows x bpr x textByte, holdBytes +
 *           concurrency x sliceHoldBytes) (ArrayBuffer chunks: outside the JS heap, inside the budget)
 *   map     rows x mapRow, join rows x (liveRow + liveByte x extra bytes) + sessions x reduceSession (v6: the
 *           aggregates REDUCE has made, before the state), state sessions x baseSession
 *   current the State kept while the new one is built (baseSessions x baseSession), the kept runs
 *           and the pool
 *   post    the new state while it settles (postFactor x state)
 * → {peak, bytes, retained, parts, sessions, version}
 */
export function estimateBaseline({ rows = 0, fetchRows = null, bytesPerRow = null, sessions = null, concurrency = 2, heldBytes = null,
  baseSessions = 0, retainedRunBytes = 0, poolWorkers = 0, partitions = null, m = MEM } = {}) {
  const r = num(rows);
  const fetched = fetchRows === null || fetchRows === undefined ? r : num(fetchRows);
  const bpr = Number(bytesPerRow) > 0 ? Number(bytesPerRow) : m.refRowBytes;
  const sess = sessions === null || sessions === undefined ? Math.ceil(r / m.rowsPerSession) : num(sessions);
  const C = Math.max(1, num(concurrency, 2) || 2);
  // 0.1.9 (design 4): the head-of-line slice streams into MAP, so one slice fewer is held
  const heldModel = Math.min(fetched * bpr * m.textByte, m.holdBytes + (C - 1) * m.sliceHoldBytes);
  const parts = {
    fixed: m.fixed + (m.siteKmv || 0) + (partitions === null || partitions === undefined ? m.partitions : num(partitions)) * (m.react + (m.traffic || 0) + (m.marks || 0)),
    held: Math.max(heldModel, num(heldBytes)),
    map: r * m.mapRow,
    join: r * (m.liveRow + m.liveByte * Math.max(0, bpr - m.refRowBytes)),
    state: sess * m.baseSession,
    current: num(baseSessions) * m.baseSession + num(retainedRunBytes) + num(poolWorkers) * m.poolWorker,
  };
  parts.post = parts.state * m.postFactor;
  parts.reduce = sess * (m.reduceSession || 0);
  const peak = Math.round(parts.fixed + parts.current + Math.max(parts.held + parts.map, parts.join + Math.max(parts.state, parts.reduce), parts.post));
  const retained = Math.round(parts.fixed + parts.current + parts.state);
  for (const k of Object.keys(parts)) parts[k] = Math.round(parts[k]);
  return { bytes: peak, peak, retained, parts, sessions: sess, version: m.version };
}

/**
 * The peak of a sliced baseline build (0.1.9 design 5.2 with review R22 and R23), bytes:
 *   fixed + current + max(cellFetch, cellWork, finalize, settle)
 *   cellFetch  held (as estimateBaseline, less the head slice, which streams) + cellRows x mapRow x dual
 *   cellWork   cellRows x (liveRow + liveByte x extra bytes) (+ cellRows x mapRow on a dual cell: the
 *              second builder's MAP store is alive) + cellSessions x reduceSession (the cell's
 *              aggregates before they are encoded) + carryRows x carryRow + tGroups x closedKey
 *              + 2 x cellSessions x partialSession (+ the partials so far with the memory store)
 *   finalize   sessions x finSession + xRows / P x xRow + min(episodes, maxEpisodes) x episodeBytes
 *              (+ sessions x memPartialSession with the memory store)
 *   settle     sessions x baseSession x postFactor
 * Inputs: rows (planned, web and extras), cellRows (the largest cell; default rows x cellSkew / cells),
 * cells, dual (1 | 2), sessions (default rows / rowsPerSession), cellSessions (default cellRows /
 * rowsPerSession), carryRows (default rows x carryShare), tGroups (default rows x tGroupShare), xRows,
 * episodes, maxEpisodes, store ("opfs" | "memory"), bytesPerRow, concurrency, heldBytes, baseSessions,
 * retainedRunBytes, poolWorkers, partitions.
 * → {peak, bytes, retained, parts, sessions, version}
 */
export function estimateSliced({ rows = 0, cellRows = null, cells = null, dual = 1, sessions = null, cellSessions = null, carryRows = null,
  tGroups = null, xRows = 0, episodes = 0, maxEpisodes = 5000, store = "opfs", bytesPerRow = null, concurrency = 2, heldBytes = null,
  baseSessions = 0, retainedRunBytes = 0, poolWorkers = 0, partitions = null, m = MEM } = {}) {
  const r = num(rows);
  const nCells = Math.max(1, num(cells, m.cells) || m.cells);
  const cr = cellRows === null || cellRows === undefined ? Math.min(r, (r * m.cellSkew) / nCells) : num(cellRows);
  const bpr = Number(bytesPerRow) > 0 ? Number(bytesPerRow) : m.refRowBytes;
  const sess = sessions === null || sessions === undefined ? Math.ceil(r / m.rowsPerSession) : num(sessions);
  const cSess = cellSessions === null || cellSessions === undefined ? Math.ceil(cr / m.rowsPerSession) : num(cellSessions);
  const C = Math.max(1, num(concurrency, 2) || 2);
  const d = Number(dual) === 2 ? 2 : 1;
  const P = partitions === null || partitions === undefined ? m.partitions : Math.max(1, num(partitions));
  const mem = store === "memory";
  const heldModel = Math.min(cr * d * bpr * m.textByte, m.holdBytes + (C - 1) * m.sliceHoldBytes);
  const parts = {
    fixed: m.fixed + (m.siteKmv || 0) + P * (m.react + (m.traffic || 0) + (m.marks || 0)),
    held: Math.max(heldModel, num(heldBytes)),
    cellMap: cr * m.mapRow * d,
    cellJoin: cr * (m.liveRow + m.liveByte * Math.max(0, bpr - m.refRowBytes)) + (d === 2 ? cr * m.mapRow : 0),
    carry: num(carryRows === null || carryRows === undefined ? r * m.carryShare : carryRows) * m.carryRow,
    closed: num(tGroups === null || tGroups === undefined ? r * m.tGroupShare : tGroups) * m.closedKey,
    partial: 2 * cSess * m.partialSession,
    cellReduce: cSess * (m.reduceSession || 0),
    memStore: mem ? sess * m.memPartialSession : 0,
    finalize: sess * m.finSession,
    finalizeX: (num(xRows) / P) * m.xRow + Math.min(num(episodes), num(maxEpisodes, 5000)) * m.episodeBytes,
    state: sess * m.baseSession,
    current: num(baseSessions) * m.baseSession + num(retainedRunBytes) + num(poolWorkers) * m.poolWorker,
  };
  parts.cellFetch = parts.held + parts.cellMap;
  parts.cellWork = parts.cellJoin + parts.cellReduce + parts.carry + parts.closed + parts.partial + parts.memStore;
  parts.final = parts.finalize + parts.finalizeX + parts.memStore;
  parts.settle = parts.state * m.postFactor;
  const peak = Math.round(parts.fixed + parts.current + Math.max(parts.cellFetch, parts.cellWork, parts.final, parts.settle));
  const retained = Math.round(parts.fixed + parts.current + parts.state);
  for (const k of Object.keys(parts)) parts[k] = Math.round(parts[k]);
  return { bytes: peak, peak, retained, parts, sessions: sess, version: m.version };
}

/** The most rows of a sliced baseline whose peak stays within `frac` of the budget (the inverse of
 * estimateSliced with the other terms of `ctx` fixed; cellRows scale with rows unless ctx.cellRows) */
export function rowsThatFitSliced(budget, ctx = {}, { frac = 1 } = {}) {
  const b = (typeof budget === "object" && budget !== null ? budget.bytes : budget) * frac;
  const { rows: _r, sessions: _s, cellSessions: _c, carryRows: _cr, tGroups: _t, ...rest } = ctx;
  const at = (rows) => estimateSliced({ ...rest, rows }).peak;
  if (!(b > 0) || at(0) > b) return 0;
  let lo = 0, hi = 1024;
  while (at(hi) <= b && hi < 2 ** 40) { lo = hi; hi *= 2; }
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (at(mid) <= b) lo = mid; else hi = mid;
  }
  return lo;
}

/** The most baseline rows whose peak stays within `frac` of the budget (the inverse of
 * estimateBaseline with the other terms of `ctx` fixed; fetch rows = rows x ctx.fetchRatio) */
export function rowsThatFitBaseline(budget, ctx = {}, { frac = 1 } = {}) {
  const b = (typeof budget === "object" && budget !== null ? budget.bytes : budget) * frac;
  const ratio = num(ctx.fetchRatio, 1) || 1;
  const at = (rows) => estimateBaseline({ ...ctx, rows, fetchRows: rows * ratio, sessions: null }).peak;
  if (!(b > 0) || at(0) > b) return 0;
  let lo = 0, hi = 1024;
  while (at(hi) <= b && hi < 2 ** 40) { lo = hi; hi *= 2; }
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (at(mid) <= b) lo = mid; else hi = mid;
  }
  return lo;
}

/** The Row budget maximum (design 3.3): 90 % of the rows that fit, in steps of 100 000 (at least 100 000) */
export function baselineRowsMax(budget, ctx = {}, { frac = 0.9, step = 100000 } = {}) {
  return Math.max(step, Math.floor((frac * rowsThatFitBaseline(budget, ctx)) / step) * step);
}

/**
 * The bytes one Analyse may use: the smallest of the cage share, deviceMemory x 0.35 GB (the
 * value is capped at 8, so 8 means 8 or more) and the page's heap limit x 0.8 (passed in init:
 * workers do not expose it); 2 GB when none is known. A setting (GB) replaces all of them.
 *   env: {deviceMemory, heapLimit, budgetGB}
 * → {bytes, source: "setting" | "cage" | "device" | "heap" | "default", deviceGB, heapLimit}
 */
export function deviceBudget({ deviceMemory = null, heapLimit = null, budgetGB = null } = {}, m = MEM) {
  const dm = Number(deviceMemory) > 0 ? Number(deviceMemory) : null;
  const hl = Number(heapLimit) > 0 ? Number(heapLimit) : null;
  if (Number(budgetGB) > 0) return { bytes: Math.round(Number(budgetGB) * GiB), source: "setting", deviceGB: dm, heapLimit: hl };
  if (dm === null && hl === null) return { bytes: 2 * GiB, source: "default", deviceGB: null, heapLimit: null };
  const cands = [["cage", m.cage]];
  if (dm !== null) cands.push(["device", dm * 0.35 * GiB]);
  if (hl !== null) cands.push(["heap", hl * 0.8]);
  let best = cands[0];
  for (const c of cands) if (c[1] < best[1]) best = c;
  return { bytes: Math.round(best[1]), source: best[0], deviceGB: dm, heapLimit: hl };
}

/** "ok" (at most 70 % of the budget) | "warn" (at most 100 %) | "block" */
export function verdict(estBytes, budget) {
  const b = typeof budget === "object" && budget !== null ? budget.bytes : budget;
  if (!(b > 0)) return "ok";
  if (estBytes <= 0.7 * b) return "ok";
  if (estBytes <= b) return "warn";
  return "block";
}

/**
 * The most live rows whose peak stays within `frac` of the budget (the inverse of estimate,
 * with the other terms of `ctx` fixed); fetchRows scale with the rows (ctx.fetchRatio, default 1).
 */
export function rowsThatFit(budget, ctx = {}, { frac = 1 } = {}) {
  const b = (typeof budget === "object" && budget !== null ? budget.bytes : budget) * frac;
  const ratio = num(ctx.fetchRatio, 1) || 1;
  const sessRatio = ctx.liveRows > 0 && ctx.sessions > 0 ? ctx.sessions / ctx.liveRows : null;
  const at = (rows) => estimate({ ...ctx, liveRows: rows, fetchRows: rows * ratio, sessions: sessRatio === null ? null : Math.ceil(rows * sessRatio) }).peak;
  if (!(b > 0) || at(0) > b) return 0;
  let lo = 0, hi = 1024;
  while (at(hi) <= b && hi < 2 ** 40) { lo = hi; hi *= 2; }
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (at(mid) <= b) lo = mid; else hi = mid;
  }
  return lo;
}

/** "1.4 GB" */
export function fmtGB(bytes) {
  return `${(Number(bytes) / GiB).toFixed(Number(bytes) >= 10 * GiB ? 0 : 1)} GB`;
}
