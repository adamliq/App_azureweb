"""Progress of a long engine run, as lines a reader can follow while it works.

entraprint's module with webprint's tag. With ``--progress`` the CLI writes to stderr (a Splunk
command's stderr lands in the job's search.log, which the page reads while it waits); one line:

    WEBPRINT_PROGRESS {"op": "detect", "step": "reduce", "label": "Sessionizing",
                       "done": 300000, "total": 710000, "rate": 51234.5, "elapsed": 5.9,
                       "steps": [["map", "Parsing", 4.12, 1200000], ...]}

``steps`` lists the steps finished so far with their seconds and item counts. The default
(``silent(None)``) writes nothing, so tests and library use pay nothing.

With a process pool, workers never talk to the parent per record: each task returns its item
count and seconds with its result, and the parent adds them with ``record()``. ``timings()``
gives ``{step: (items, seconds)}`` for ``webprint bench``; nothing here enters a report or a
state file (timings would break byte-identical output).
"""
from __future__ import annotations

import json
import sys
import time

TAG = "WEBPRINT_PROGRESS"

# Steps used by the engine (DESIGN.md section 17.2), in pipeline order.
STEPS = ("map", "join", "reduce", "cross", "fingerprint", "embed", "store", "neighbours",
         "clusters", "motifs", "archetypes", "campaigns", "killchain", "tune", "triage", "save")


class Progress:
    """step(name, label, total) starts a step; tick(done) reports within it (at most every
    ``every`` seconds); finish() closes the last step. Items done in a step are its last tick
    plus anything added with count()/record()."""

    def __init__(self, op: str, stream=None, every: float = 0.5) -> None:
        self.op, self.stream, self.every = op, stream, every
        self.t0 = time.time()
        self.steps: list[list] = []          # [name, label, seconds, items]
        self.cur: list | None = None         # [name, label, started, total, done]
        self.last = 0.0
        self.extra: dict = {}
        self._timings: dict[str, list[float]] = {}   # step -> [items, seconds]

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
        msg = {"op": self.op, "step": name, "label": label, "done": done, "total": total,
               "rate": round(done / took, 1) if done and took > 0 else None,
               "elapsed": round(now - self.t0, 2), "steps": self.steps, **self.extra}
        try:
            self.stream.write(f"{TAG} {json.dumps(msg, separators=(',', ':'))}\n")
            self.stream.flush()
        except (OSError, ValueError):  # a closed stderr must never stop the analysis
            self.stream = None

    def step(self, name: str, label: str, total: int | None = None) -> None:
        self._close()
        self.cur = [name, label, time.time(), total, 0]
        self._emit(force=True)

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

    def finish(self) -> None:
        self._close()
        if self.stream is not None:
            self.cur = ["done", "Done", time.time(), None, 0]
            self._emit(force=True)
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


def stderr(op: str) -> Progress:
    return Progress(op, sys.stderr)
