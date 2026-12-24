"""Progress of a long engine run, as lines a reader can follow while it works.

entraprint's module with webprint's tag. With ``--progress`` the CLI writes to stderr (a Splunk
command's stderr lands in the job's search.log, which the page reads while it waits); one line:

    WEBPRINT_PROGRESS {"op": "detect", "step": "reduce", "label": "Sessionizing",
                       "done": 300000, "total": 710000, "rate": 51234.5, "elapsed": 5.9,
                       "steps": [["map", "Parsing", 4.12, 1200000], ...]}

``steps`` lists the steps finished so far with their seconds and item counts. The default
(``silent(None)``) writes nothing, so tests and library use pay nothing.

Version 2 (splunk/DESIGN.md 8.4, the same protocol as the browser engine's
splunk/ui/src/engine/progress.js) adds ``"v": 2``, ``"unit"``, ``"total_kind"`` (exact |
estimate), ``"eta"`` (only under the rules of ``eta_secs``), ``"params"`` (first line only),
``"skipped"`` ({stage: why}), ``"warn"`` and ``"counts"``; the last line carries ``"status"``
and ``"summary"``. ``STAGES`` holds the stage ids and labels of the browser catalog.

With a process pool, workers never talk to the parent per record: each task returns its item
count and seconds with its result, and the parent adds them with ``record()``. ``timings()``
gives ``{step: (items, seconds)}`` for ``webprint bench``; nothing here enters a report or a
state file (timings would break byte-identical output).
"""
from __future__ import annotations

import json
import math
import sys
import time

TAG = "WEBPRINT_PROGRESS"

# The stage catalog of progress v2: (id, label), equal to STAGES in
# splunk/ui/src/engine/progress.js (exported to generated/vectors.json "progress").
STAGES = (
    ("queue", "Waiting for the previous job to stop"),
    ("read", "Reading files"),
    ("context", "Querying Splunk context"),
    ("plan", "Estimating the window"),
    ("fetch", "Fetching from Splunk"),
    ("ingest", "Parsing files"),
    ("parse", "Parsing fetched rows"),
    ("map", "Reading records"),
    ("join", "Joining sources"),
    ("extras", "Entra / Defender / Key Vault"),
    ("reduce", "Building sessions"),
    ("cross", "Merging partitions"),
    ("fingerprint", "Fingerprinting sessions"),
    ("embed", "Embedding vectors"),
    ("store", "Writing the vector index"),
    ("neighbours", "Scoring against the baseline"),
    ("clusters", "Clustering outliers"),
    ("patterns", "Matching patterns and campaigns"),
    ("classify", "Classifying sessions"),
    ("ips", "Building the Threat IPs table"),
    ("results", "Writing results"),
    ("analyst", "Analyst checks"),
    ("attach", "Attaching Splunk context"),
    ("tune", "Tuning thresholds"),
    ("save", "Saving to browser storage"),
    ("lock", "Waiting for another tab's save"),
    ("export", "Packing state"),
    ("import", "Unpacking state"),
    ("verify", "Checking against the Python reference"),
    ("restore", "Restoring your baseline"),
)
LABELS = dict(STAGES)
MAX_WARN = 20


def label(stage: str) -> str:
    """The catalog label of a stage id (the id itself outside the catalog)."""
    return LABELS.get(stage, stage)


def eta_secs(done, total, secs, ewma, avg):
    """Seconds left in the current stage, or None (never invented): a known total, at least 5 %
    done, at least 3 s into the stage, not done yet; the slower of the two rates; rounded up to
    5 s below a minute and to whole minutes above. Equal to etaSecs in progress.js."""
    if total is None or not total > 0 or done is None:
        return None
    if done >= total or done < 0.05 * total or secs < 3:
        return None
    rates = [r for r in (ewma, avg) if isinstance(r, (int, float)) and r > 0 and math.isfinite(r)]
    if not rates:
        return None
    raw = (total - done) / min(rates)
    if not math.isfinite(raw):
        return None
    return max(5, math.ceil(raw / 5) * 5) if raw < 60 else math.ceil(raw / 60) * 60

# Steps used by the engine (DESIGN.md section 17.2), in pipeline order.
STEPS = ("map", "join", "reduce", "cross", "fingerprint", "embed", "store", "neighbours",
         "clusters", "motifs", "archetypes", "campaigns", "killchain", "tune", "triage", "save")


class Progress:
    """step(name, label, total) starts a step; tick(done) reports within it (at most every
    ``every`` seconds); finish() closes the last step. Items done in a step are its last tick
    plus anything added with count()/record()."""

    def __init__(self, op: str, stream=None, every: float = 0.5, params: dict | None = None) -> None:
        self.op, self.stream, self.every = op, stream, every
        self.t0 = time.time()
        self.steps: list[list] = []          # [name, label, seconds, items]
        self.cur: list | None = None         # [name, label, started, total, done]
        self.last = 0.0
        self.extra: dict = {}
        self._timings: dict[str, list[float]] = {}   # step -> [items, seconds]
        # v2: the unit and total kind of the current step, params (first line), skipped
        # stages, warnings and job-wide counts; rate samples for the ETA
        self.params = params
        self.unit: str | None = None
        self.total_kind: str | None = None
        self.skipped: dict[str, str] = {}
        self.warns: list[dict] = []
        self.counts: dict = {}
        self.lines = 0
        self._pt: tuple[float, int] | None = None
        self._ewma: float | None = None

    # ---------------------------------------------------------------------------- reporting
    def _emit(self, force: bool = False) -> None:
        if self.stream is None or self.cur is None:
            return
        now = time.time()
        if not force and now - self.last < self.every:
            return
        self.last = now
        name, label, started, total, done = self.cur
        took = now - started
        avg = done / took if done and took > 0 else None
        if self._pt is None or now - self._pt[0] >= 0.2:
            if self._pt is not None and now > self._pt[0]:
                inst = (done - self._pt[1]) / (now - self._pt[0])
                self._ewma = inst if self._ewma is None else 0.3 * inst + 0.7 * self._ewma
            self._pt = (now, done)
        msg = {"op": self.op, "step": name, "label": label, "done": done, "total": total,
               "rate": round(done / took, 1) if done and took > 0 else None,
               "elapsed": round(now - self.t0, 2), "steps": self.steps, **self.extra}
        msg["v"] = 2
        msg["unit"] = self.unit
        msg["total_kind"] = self.total_kind if total is not None else None
        eta = eta_secs(done, total, took, self._ewma, avg)
        if eta is not None:
            msg["eta"] = eta
        if self.lines == 0 and self.params is not None:
            msg["params"] = self.params
        if self.skipped:
            msg["skipped"] = self.skipped
        msg["warn"] = self.warns
        msg["counts"] = self.counts
        msg.update(self._final)
        self.lines += 1
        try:
            self.stream.write(f"{TAG} {json.dumps(msg, separators=(',', ':'))}\n")
            self.stream.flush()
        except (OSError, ValueError):  # a closed stderr must never stop the analysis
            self.stream = None

    _final: dict = {}

    def step(self, name: str, label: str | None = None, total: int | None = None,
             unit: str | None = None, total_kind: str = "exact") -> None:
        """Start step `name` (its catalog label unless one is given)."""
        self._close()
        self.cur = [name, label if label is not None else LABELS.get(name, name), time.time(),
                    total, 0]
        self.unit = unit
        self.total_kind = total_kind if total is not None else None
        self._pt, self._ewma = None, None
        self._emit(force=True)

    def skip(self, name: str, why: str) -> None:
        """A planned stage that does not run (``--no-baseline``: neighbours, clusters)."""
        self.skipped[name] = why

    def warn(self, code: str, text: str, key: str = "") -> None:
        """A warning, deduplicated by code and key (a repeat counts n); written at once."""
        for w in self.warns:
            if w["code"] == code and w.get("key", "") == key:
                w["n"] += 1
                break
        else:
            w = {"code": code, "text": text[:160], "n": 1, "t": round(time.time() - self.t0, 2)}
            if key:
                w["key"] = key
            self.warns.append(w)
            del self.warns[:-MAX_WARN]
        self._emit(force=True)

    def put(self, key: str, value) -> None:
        """A job-wide count (records, sessions, flagged ...)."""
        self.counts[key] = value

    def add_count(self, key: str, n: int = 1) -> None:
        self.counts[key] = self.counts.get(key, 0) + n

    def tick(self, done: int, total: int | None = None) -> None:
        if self.cur is None:
            return
        if total is not None:
            self.cur[3] = total
        self.cur[4] = done
        self._emit()

    def count(self, items: int) -> None:
        """Add items to the current step (a finished pool task, a flushed batch)."""
        if self.cur is not None:
            self.cur[4] += items
            self._emit()

    def record(self, step: str, items: int, seconds: float) -> None:
        """Add a worker's own count and seconds for `step` (sent back with its task result), so
        bench sees per-stage CPU time even when stages overlap in a pool."""
        t = self._timings.setdefault(step, [0, 0.0])
        t[0] += items
        t[1] += seconds

    def note(self, **kw) -> None:
        """Facts the reader may show next to the step (records read, sessions found)."""
        self.extra.update(kw)

    # ------------------------------------------------------------------------------ closing
    def _close(self) -> None:
        if self.cur is not None:
            name, label, started, _, done = self.cur
            secs = time.time() - started
            self.steps.append([name, label, round(secs, 3), done])
            if name not in self._timings:
                self._timings[name] = [done, secs]
            self.cur = None

    def finish(self, status: str = "done", outcome: dict | None = None) -> None:
        self._close()
        if self.stream is not None:
            self.cur = ["done", "Done", time.time(), None, 0]
            self.unit = self.total_kind = None
            self._final = {"status": status, "summary": {
                "status": status, "secs": round(time.time() - self.t0, 2),
                "stages": [[n, s, i, None] for n, _lab, s, i in self.steps],
                "counts": dict(self.counts),
                "warn": [{"code": w["code"], "text": w["text"], "n": w["n"]} for w in self.warns],
                "outcome": outcome}}
            self._emit(force=True)
            self._final = {}
            self.cur = None

    def summary(self) -> dict:
        """Seconds in all and per step, the step still open counted up to now."""
        now = time.time()
        steps = [list(s) for s in self.steps]
        if self.cur:
            steps.append([self.cur[0], self.cur[1], round(now - self.cur[2], 3), self.cur[4]])
        return {"seconds": round(now - self.t0, 2),
                "steps": [{"step": n, "label": lab, "seconds": s, "items": i}
                          for n, lab, s, i in steps]}

    def timings(self) -> dict[str, tuple[int, float]]:
        """{step: (items, seconds)}: workers' recorded time where given, else wall time of the
        step in this process."""
        out = {k: (int(v[0]), float(v[1])) for k, v in self._timings.items()}
        if self.cur is not None and self.cur[0] not in out:
            out[self.cur[0]] = (int(self.cur[4]), time.time() - self.cur[2])
        return out


def silent(prog: "Progress | None") -> "Progress":
    """The progress to report to: the one given, or one that writes nothing."""
    return prog if prog is not None else Progress("none")


def stderr(op: str, params: dict | None = None) -> Progress:
    return Progress(op, sys.stderr, params=params)
