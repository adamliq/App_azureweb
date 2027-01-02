"""The baseline budget and sampling block (0.1.8, splunk/DESIGN.md 7.4; design section 3).

The planner that chooses a sampled baseline's time blocks lives in the browser only
(splunk/ui/src/ingest/plan.js): Python is given the blocks (``--baseline-window "a,b;c,d"``)
and the sampling facts (``--baseline-sampled "method=tiles;tile_s=900;..."``) and writes them
unchanged into the state (``state.json`` "sampling", format 3) and the report
(``report["sampling"]["baseline"]``). The constants here are exported to the browser through
``jsexport.tables()["baseline_budget"]``, so the two sides cannot drift.

Every value of the sampling block is an integer, a list of integers or one fixed word, so
Python and JS print it identically.
"""
from __future__ import annotations

import re
from typing import Mapping, Sequence

SAMPLING_V = 1
METHODS = ("tiles",)
MIN_PCT_DEFAULT = 2                 # the refusal floor (user decision: 2 %, configurable 1-100)
MIN_PCT_RANGE = (1, 100)
FILL = 0.9                          # a raised budget aims at min / FILL of the rows
ROWS_MAX_FRAC = 0.9                 # the Row budget maximum: 90 % of the rows that fit
BUDGET_MIN_ROWS = 100_000
BUDGET_STEP_ROWS = 100_000
BUDGET_DEFAULT_ROWS = 1_000_000
TILE_LADDER_S = (43200, 21600, 10800, 7200, 3600, 1800, 900)
MIN_TILE_S = 900
FINE_CENSUS_S = 900                 # the census of sub-hour tiles (R8)
FETCH_RATIO_MAX = 4                 # (tile + 2 x pad) / tile: smaller tiles need the SPL window clause
STRATA = "utc_weekday_halfday"
N_STRATA = 14
K_REPLAN = 1.25                     # measured / planned rows above this: re-plan once
K_REPLAN_BEFORE = 0.25              # ... while less than this share of the plan was fetched
LATE_S = 3600                       # sampled plans skip tiles ending later than now - LATE_S (R10)
CENSUS_REUSE_S = 600                # a re-plan reuses the census only while it is this fresh (R23)
WINDOW_PUSHDOWN = ("off", "sampled", "on")
WINDOW_PUSHDOWN_DEFAULT = "sampled"
ABORT_AT_BASELINE = 1.0             # the baseline watchdog stops at the budget (detect: 1.15)
WARN_AT_BASELINE = 0.85

# the job path (ingest/rest.js, quota.js; design 3.5, R13-R21)
JOBS = {
    "IDLE_MS": 25000, "DISPATCH_RETRIES": 12, "PAGE_RETRIES": 8, "SLICE_RETRIES": 3,
    "BACKOFF_MS": 1000, "BACKOFF_CAP_MS": 30000, "RETRY_AFTER_CAP_S": 120,
    "JITTER": [0.75, 1.25], "RETRY_STATUS": [408, 429, 502, 503, 504],
    "QUEUE_WAIT_MAX_S": 600, "RETRY_BUDGET": 60,
    "QUOTA_ADMIN": {"disk_mb": 10000, "jobs": 50}, "QUOTA_USER": {"disk_mb": 100, "jobs": 3},
    "QUOTA_FILL": 0.8, "JOBS_RESERVED": 1, "CONCURRENCY_MAX": 4,
    "SLICE_HOLD_BYTES": 64 * 2 ** 20, "MIN_SLICE_ROWS": 5000, "DISK_BYTES_PER_ROW_DEFAULT": 600,
    "JOB_TTL_S": 600, "JOB_AUTO_CANCEL_S": 180, "JOB_STALL_S": 600, "TOUCH_S": 120,
    "POLL_MS": 750, "POLL_MAX_MS": 5000, "QUOTA_CACHE_S": 600, "ADAPT_DOWN_S": 60,
    "ADAPT_UP_AFTER": 5, "QUEUE_SLOW_S": 30, "MAX_COUNT_MIN": 500000, "MAX_COUNT_FACTOR": 10,
}

# 0.1.9 (design 6 and 19): the sliced baseline build. A Splunk baseline window is cut at the
# UTC grid of CELL_S into cells; a cell busier than CELL_ROWS_REF planned rows is split into
# equal sub-cells of the largest SUBCELL_LADDER length whose busiest one holds at most that
# (review R7: a function of the census only, never of the memory budget). A join group is
# carried to the next cell while its newest item is within J = max(JOIN_CARRY_S,
# join_ttl + JOIN_TTL_MARGIN_S) of the cell end (R1); a join reference that recurs after its
# group was joined restarts the build from that cell with the key sticky (D5), at most
# STICKY_MAX_RESTARTS times, STICKY_MAX_KEYS keys and STICKY_MAX_ITEMS carried items, else the
# one-shot. seq0 of a cell = floor((s0 - SEQ_EPOCH) / SEQ_STEP_S) * 2^SEQ_BITS (R24).
CELL_S = 21600
SUBCELL_LADDER = (10800, 7200, 5400, 3600, 2700, 1800, 900)
CELL_ROWS_REF = 1_500_000
JOIN_CARRY_S = 600
JOIN_TTL_MARGIN_S = 60
STICKY_MAX_RESTARTS = 3
STICKY_MAX_KEYS = 64
STICKY_MAX_ITEMS = 100_000
STICKY_J_S = CELL_S                 # a sticky key's group is carried while its newest item is this recent
PIN_MAX_S = 2 * CELL_S              # R6: a carry older than this stops the sliced build (join_span)
SEQ_EPOCH = 1577836800              # 2020-01-01 UTC
SEQ_STEP_S = 900
SEQ_BITS = 30
SLICED_ENGINE_V = 1
WINDOW_PUSHDOWN_BASELINE_DEFAULT = "on"     # D2: every baseline cell sends only its own rows
# 0.1.9 stage C (design 5.3, 8-11, 19): the stored cells (partials) of the browser, their
# lifetime and the planner's exact threshold on the sliced memory model
EXACT_ROWS_CAP = 6_000_000          # D7: the largest exact sliced baseline (measured in Chromium)
SAMPLED_DEFAULT_ROWS = 3_000_000    # D6: a default budget's sample target is min(rowsMax, this)
CACHE_IDLE_TTL_H = 48               # D4: a stored cell no build used for this long is deleted
CACHE_TTL_RANGE_H = (0, 336)        # the Settings range (0: stored cells only resume their build)
RESUME_MAX_S = 86400                # an unfinished build older than this is built again (cells reused)
OPFS_FILL = 0.8                     # a write keeps the origin's usage below this share of the quota
OPFS_RESERVE_MB = 64                # ... less this reserve
PARTIAL_FORMAT = 1                  # the .wpp / .wpk file format (OPFS only)
MANIFEST_V = 1
FRESH_VARIANTS = True               # D8: a cell starting a UTC day also stores its window-start variant
SESSIONS_REPLAN_AFTER = 0.10        # the session re-plan: after this share of the cells ...
SESSIONS_REPLAN_BEFORE = 0.25       # ... and before this one
ORPHAN_AGE_S = 3600                 # files the manifest does not list are removed after this


def sliced_constants() -> dict:
    return {"cell_s": CELL_S, "subcell_ladder": list(SUBCELL_LADDER), "cell_rows_ref": CELL_ROWS_REF,
            "join_carry_s": JOIN_CARRY_S, "join_ttl_margin_s": JOIN_TTL_MARGIN_S,
            "sticky_max_restarts": STICKY_MAX_RESTARTS, "sticky_max_keys": STICKY_MAX_KEYS,
            "sticky_max_items": STICKY_MAX_ITEMS, "sticky_j_s": STICKY_J_S, "pin_max_s": PIN_MAX_S,
            "seq_epoch": SEQ_EPOCH, "seq_step_s": SEQ_STEP_S, "seq_bits": SEQ_BITS,
            "sliced_engine_v": SLICED_ENGINE_V,
            "window_pushdown_baseline_default": WINDOW_PUSHDOWN_BASELINE_DEFAULT,
            "exact_rows_cap": EXACT_ROWS_CAP, "sampled_default_rows": SAMPLED_DEFAULT_ROWS,
            "cache_idle_ttl_h": CACHE_IDLE_TTL_H, "cache_ttl_range_h": list(CACHE_TTL_RANGE_H),
            "resume_max_s": RESUME_MAX_S, "opfs_fill": OPFS_FILL, "opfs_reserve_mb": OPFS_RESERVE_MB,
            "partial_format": PARTIAL_FORMAT, "manifest_v": MANIFEST_V, "fresh_variants": FRESH_VARIANTS,
            "sessions_replan_after": SESSIONS_REPLAN_AFTER, "sessions_replan_before": SESSIONS_REPLAN_BEFORE,
            "orphan_age_s": ORPHAN_AGE_S}


def join_carry_s(join_ttl) -> int:
    """J of a config (review R1): a join group closes only once its newest item is this far
    from the cell end, so a WAF hit within join_ttl of its access row never trips the guard."""
    return max(JOIN_CARRY_S, int(float(join_ttl)) + JOIN_TTL_MARGIN_S)


KEYS = ("blocks", "budget_rows", "est_rows", "fraction_bp", "method", "min_bp", "strata",
        "tile_s", "total_rows", "v")
_INT_KEYS = ("budget_rows", "est_rows", "fraction_bp", "min_bp", "tile_s", "total_rows")
_MAX_INT = 2 ** 53 - 1


def constants() -> dict:
    """The constants the browser reads (generated/tables.json "baseline_budget")."""
    return {"sampling_v": SAMPLING_V, "min_pct_default": MIN_PCT_DEFAULT,
            "min_pct_range": list(MIN_PCT_RANGE), "fill": FILL, "rows_max_frac": ROWS_MAX_FRAC,
            "budget_min_rows": BUDGET_MIN_ROWS, "budget_step_rows": BUDGET_STEP_ROWS,
            "budget_default_rows": BUDGET_DEFAULT_ROWS, "tile_ladder_s": list(TILE_LADDER_S),
            "min_tile_s": MIN_TILE_S, "fine_census_s": FINE_CENSUS_S,
            "fetch_ratio_max": FETCH_RATIO_MAX, "strata": STRATA, "n_strata": N_STRATA,
            "k_replan": K_REPLAN, "k_replan_before": K_REPLAN_BEFORE, "late_s": LATE_S,
            "census_reuse_s": CENSUS_REUSE_S, "window_pushdown": list(WINDOW_PUSHDOWN),
            "window_pushdown_default": WINDOW_PUSHDOWN_DEFAULT,
            "abort_at_baseline": ABORT_AT_BASELINE, "warn_at_baseline": WARN_AT_BASELINE,
            "jobs": dict(JOBS), "sliced": sliced_constants()}


def _int(v, lo: int = 0, hi: int = _MAX_INT) -> bool:
    return type(v) is int and lo <= v <= hi


def check_sampling(d) -> dict:
    """A sampling block as JSON gives it (state.json, a report): the exact keys of KEYS with
    their types and ranges; blocks sorted, disjoint, non-empty. Returns it with the keys sorted;
    raises ValueError. engine/baseline sampling.js checkSampling applies the same rules."""
    if not isinstance(d, Mapping):
        raise ValueError("sampling: not an object")
    if sorted(d) != list(KEYS):
        raise ValueError(f"sampling: keys {sorted(d)}, expected {list(KEYS)}")
    if d["v"] != SAMPLING_V or type(d["v"]) is not int:
        raise ValueError(f"sampling: v {d['v']!r}, expected {SAMPLING_V}")
    if d["method"] not in METHODS:
        raise ValueError(f"sampling: method {d['method']!r}")
    for k in _INT_KEYS:
        if not _int(d[k]):
            raise ValueError(f"sampling: {k} must be a whole number >= 0")
    if not (1 <= d["fraction_bp"] <= 10000 and 1 <= d["min_bp"] <= 10000):
        raise ValueError("sampling: fraction_bp and min_bp are 1..10000")
    if d["tile_s"] < 1:
        raise ValueError("sampling: tile_s must be positive")
    st = d["strata"]
    if not (isinstance(st, list) and len(st) == 2 and all(_int(x, 0, N_STRATA) for x in st)
            and st[0] <= st[1]):
        raise ValueError("sampling: strata must be [covered, present], 0..14")
    bl = d["blocks"]
    if not isinstance(bl, list) or not bl:
        raise ValueError("sampling: blocks must be a non-empty list")
    last = None
    for b in bl:
        if not (isinstance(b, list) and len(b) == 2 and all(_int(x) for x in b) and b[0] < b[1]):
            raise ValueError("sampling: a block is [a, b] whole seconds with a < b")
        if last is not None and b[0] < last:
            raise ValueError("sampling: blocks must be sorted and disjoint")
        last = b[1]
    return {k: ([list(b) for b in d[k]] if k == "blocks" else list(d[k]) if k == "strata"
                else d[k]) for k in KEYS}


_SAMPLED_KEYS = ("method", "tile_s", "budget_rows", "est_rows", "total_rows", "fraction_bp",
                 "min_bp", "strata")
_NUM_RE = re.compile(r"(?:0|[1-9][0-9]{0,15})\Z", re.ASCII)


def parse_sampled(text: str, blocks: Sequence[Sequence[float]]) -> dict:
    """``--baseline-sampled "method=tiles;tile_s=900;budget_rows=N;est_rows=N;total_rows=N;
    fraction_bp=N;min_bp=N;strata=C/P"`` with the blocks of ``--baseline-window``: the
    sampling block (check_sampling's form). Every key once; the blocks must be whole seconds."""
    if not isinstance(text, str) or not text:
        raise ValueError("--baseline-sampled: empty")
    got: dict = {}
    for part in text.split(";"):
        k, sep, v = part.partition("=")
        if not sep or k not in _SAMPLED_KEYS or k in got:
            raise ValueError(f"--baseline-sampled: bad or repeated field {part!r}")
        got[k] = v
    if sorted(got) != sorted(_SAMPLED_KEYS):
        raise ValueError(f"--baseline-sampled: needs {', '.join(_SAMPLED_KEYS)}")
    out: dict = {"v": SAMPLING_V, "method": got["method"]}
    for k in _SAMPLED_KEYS[1:-1]:
        if not _NUM_RE.match(got[k]):
            raise ValueError(f"--baseline-sampled: {k} must be a whole number")
        out[k] = int(got[k])
    c, sep, p = got["strata"].partition("/")
    if not sep or not _NUM_RE.match(c) or not _NUM_RE.match(p):
        raise ValueError("--baseline-sampled: strata must be C/P")
    out["strata"] = [int(c), int(p)]
    bl = []
    for a, b in blocks or ():
        if float(a) != int(a) or float(b) != int(b):
            raise ValueError("--baseline-sampled: the blocks must be whole seconds")
        bl.append([int(a), int(b)])
    out["blocks"] = bl
    return check_sampling(out)


def sampled_arg(s: Mapping) -> str:
    """The --baseline-sampled text of a block (the inverse of parse_sampled)."""
    return (f"method={s['method']};tile_s={s['tile_s']};budget_rows={s['budget_rows']};"
            f"est_rows={s['est_rows']};total_rows={s['total_rows']};"
            f"fraction_bp={s['fraction_bp']};min_bp={s['min_bp']};"
            f"strata={s['strata'][0]}/{s['strata'][1]}")


def fmt_bp(bp: int) -> str:
    """Basis points as a percentage with one decimal, rounded down ("2.0 %" for 208)."""
    bp = int(bp)
    return f"{bp // 100}.{(bp % 100) // 10} %"


def fmt_tile(s: int) -> str:
    s = int(s)
    if s % 3600 == 0:
        h = s // 3600
        return f"{h} h"
    return f"{s // 60} min"


def sampled_line(s: Mapping | None) -> str | None:
    """The one line the LLM prompt and the human outputs carry for a sampled baseline."""
    if not s:
        return None
    return (f"Baseline: sampled {fmt_bp(s['fraction_bp'])} (time blocks of "
            f"{fmt_tile(s['tile_s'])}, {s['strata'][0]} of {s['strata'][1]} periods); "
            "scores compare with this sample.")


def kql_line(s: Mapping | None) -> str | None:
    if not s:
        return None
    return f"// baseline: sampled {fmt_bp(s['fraction_bp'])} (time blocks)"


def vectors() -> dict:
    """check_sampling / parse_sampled vectors for the JS twin (vectors.json "sampling")."""
    ok = {"blocks": [[1796601600, 1796602500], [1796688000, 1796688900]], "budget_rows": 1110000,
          "est_rows": 1046000, "fraction_bp": 208, "method": "tiles", "min_bp": 200,
          "strata": [14, 14], "tile_s": 900, "total_rows": 50120000, "v": 1}
    bad = []
    for k, v in (("v", 2), ("method", "entity"), ("fraction_bp", 0), ("fraction_bp", 10001),
                 ("min_bp", 1.5), ("tile_s", 0), ("strata", [15, 14]), ("strata", [3, 2]),
                 ("blocks", []), ("blocks", [[5, 5]]), ("blocks", [[10, 20], [15, 30]]),
                 ("est_rows", -1), ("total_rows", "9"), ("budget_rows", True)):
        bad.append({**ok, k: v})
    bad.append({k: v for k, v in ok.items() if k != "v"})
    bad.append({**ok, "pushdown": True})
    text = sampled_arg(ok)
    return {"ok": [ok], "bad": bad, "arg": text, "line": sampled_line(ok), "kql": kql_line(ok),
            "fmt_bp": [[b, fmt_bp(b)] for b in (100, 199, 200, 208, 1234, 9999, 10000)]}
