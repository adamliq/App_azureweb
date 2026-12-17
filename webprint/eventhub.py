"""Consume Azure web diagnostic logs from Event Hubs into redacted hourly JSONL files.

Diagnostic settings ("Stream to an event hub") on a Front Door profile, an API Management
service or an App Service site send each batch of records as one Event Hub message whose body is
``{"records": [...]}``. This module receives those messages and appends the records of the four
web categories, redacted (``parser.redact_record``: no cookies, bodies, subscription keys, query
values or secret-looking WAF match values), one per line, to hourly files per partition:

    <out>/web-YYYYMMDDTHH-p<partition>.jsonl

keyed on each record's own ``time``. ``webprint baseline`` / ``detect`` read those files and
split them into byte ranges for the worker pool. Optional extra sources (Defender process
events, Key Vault, Entra audit and sign-ins, Graph activity: DESIGN.md section 13.9) go to
``x-YYYYMMDDTHH-p<partition>.jsonl``, redacted by ``extras.redact_extra``, so a web-only run can
leave them out by name. Each source usually has its own hub; run one ``consume`` per hub with the
same ``--out``.

Requires ``pip install 'webprint[eventhub]'`` (azure-eventhub, azure-identity and
azure-eventhub-checkpointstoreblob for durable checkpoints).

Authentication, in order of preference:

* ``--namespace NS.servicebus.windows.net`` with Microsoft Entra auth (DefaultAzureCredential:
  managed identity, workload identity, az login...). Grant the identity "Azure Event Hubs Data
  Receiver" on the event hub (and "Storage Blob Data Contributor" on the checkpoint container).
* ``--connection-string`` or the EVENTHUB_CONNECTION_STRING environment variable (a Listen-only
  shared access policy).

Throughput (DESIGN.md section 2.7): batches of up to 300 events with prefetch 600, one file per
(hour, partition) so partitions and processes never share a file or a lock, and checkpoints in
bulk: a partition checkpoints after ``checkpoint_events`` events or ``checkpoint_seconds``,
whichever comes first, and only after its files were flushed and fsynced (one fsync per file
per checkpoint, not per batch). A crash replays at most one checkpoint interval; the parser
removes the duplicates.
"""
from __future__ import annotations

import gzip
import heapq
import json
import os
import re
import shutil
import threading
import time
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Iterator, Sequence

from . import jsonio
from .config import extra_category, web_category
from .parser import _category, parse_time, records_from_body, redact_record

_FILE_RE = re.compile(r"^(?P<prefix>[A-Za-z0-9_]+)-(?P<hour>\d{8}T\d{2})-p(?P<part>[^.]+)\.jsonl$")


def _dumps_line(rec: dict) -> bytes:
    """One JSON line. orjson when available (these lines are *inputs*, never compared
    outputs, so its byte layout does not matter); else compact stdlib JSON."""
    if jsonio.ORJSON:
        import orjson
        try:
            return orjson.dumps(rec) + b"\n"
        except TypeError:   # e.g. integers beyond 64 bits
            pass
    return json.dumps(rec, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


def _hour_of(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y%m%dT%H")


def _is_vault(rec: dict) -> bool:
    rid = rec.get("resourceId") or rec.get("ResourceId") or ""
    return isinstance(rid, str) and "/VAULTS/" in rid.upper()


class JsonlSink:
    """Appends redacted records to hourly per-partition JSONL files.

    Only cfg.categories are kept (matched through CATEGORY_ALIASES, case-insensitively, on the
    raw category before anything else is read), plus extra-source records of
    cfg.extra_categories (Key Vault AuditEvent only for vaults). One file handle per (hour,
    partition), at most `max_open` open, the least recently used closed first (flushed and
    fsynced as it closes, so a later sync() has nothing left to do for it). Thread-safe: the
    SDK calls back from one thread per partition."""

    def __init__(self, out_dir: str | Path, cfg, *, prefix: str = "web",
                 gzip_after_hours: int = 0, retention_hours: int = 0, max_open: int = 64) -> None:
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.cfg = cfg
        self.prefix = prefix
        self.gzip_after_hours = gzip_after_hours
        self.retention_hours = retention_hours
        self.max_open = max(1, max_open)
        self.cats = frozenset(cfg.categories)
        self.extras = frozenset(cfg.extra_categories or ())
        self.lock = threading.Lock()
        self.stats: Counter[str] = Counter()
        # (prefix, UTC hour number, partition) -> file path: building a Path and formatting the
        # hour cost about 10% of the sink per record; bounded (cleared past 4096 entries)
        self._paths: dict[tuple, Path] = {}
        self._open: OrderedDict[Path, object] = OrderedDict()   # path -> binary file handle
        self._dirty: dict[str, set[Path]] = {}                  # partition -> written, unsynced
        self.partitions: set[str] = set()                       # partitions this sink wrote
        self.fsyncs = 0

    # ------------------------------------------------------------------------------ routing
    def _route(self, rec: dict) -> tuple[str, str]:
        """(file prefix, source) for a record to keep, or ("", "") to skip it."""
        raw = _category(rec)
        cat = web_category(raw) if isinstance(raw, str) else ""
        if cat:
            return (self.prefix, cat) if cat in self.cats else ("", "")
        src = extra_category(raw) if isinstance(raw, str) else ""
        if src and src in self.extras and (src != "kv" or _is_vault(rec)):
            return "x", src
        return "", ""

    def path_for(self, rec: dict, partition: str = "0", prefix: str | None = None) -> Path:
        """<out>/<prefix>-YYYYMMDDTHH-p<partition>.jsonl for the record's own time (now when it
        has none)."""
        ts = parse_time(rec.get("time") or rec.get("Time") or rec.get("TimeGenerated")) \
            or time.time()
        if prefix is None:
            prefix = self._route(rec)[0] or self.prefix
        key = (prefix, int(ts // 3600), partition)
        p = self._paths.get(key)
        if p is None:
            if len(self._paths) >= 4096:
                self._paths.clear()
            p = self._paths[key] = self.out / f"{prefix}-{_hour_of(ts)}-p{partition}.jsonl"
        return p

    # ------------------------------------------------------------------------------ writing
    def _handle(self, path: Path):
        fh = self._open.get(path)
        if fh is not None:
            self._open.move_to_end(path)
            return fh
        while len(self._open) >= self.max_open:
            old, ofh = self._open.popitem(last=False)
            ofh.flush()
            os.fsync(ofh.fileno())
            self.fsyncs += 1
            ofh.close()
            for paths in self._dirty.values():
                paths.discard(old)
            self.stats["files_closed"] += 1
        fh = open(path, "ab")
        self._open[path] = fh
        return fh

    def write_bodies(self, bodies: Iterable, partition: str = "0",
                     collect: list | None = None) -> int:
        """Write the kept records of several Event Hub bodies; return how many were kept.
        `collect`, when given, receives the redacted records (the `watch` feed)."""
        by_file: dict[Path, list[bytes]] = {}
        kept = 0
        redact_extra = None
        for body in bodies:
            try:
                recs = records_from_body(body, self.stats)
            except (ValueError, UnicodeDecodeError):
                self.stats["bad_messages"] += 1
                continue
            for rec in recs:
                prefix, src = self._route(rec)
                if not prefix:
                    self.stats["skipped_records"] += 1
                    continue
                if prefix == "x":
                    if redact_extra is None:
                        from .extras import redact_extra   # optional layer, imported on use
                    clean = redact_extra(rec, src, self.cfg)
                else:
                    clean = redact_record(rec)
                path = self.path_for(clean, partition, prefix)
                by_file.setdefault(path, []).append(_dumps_line(clean))
                if collect is not None:
                    collect.append(clean)
                self.stats[src] += 1
                kept += 1
        if by_file:
            with self.lock:
                for path, lines in by_file.items():
                    fh = self._handle(path)
                    fh.write(b"".join(lines))
                    self._dirty.setdefault(partition, set()).add(path)
                self.partitions.add(str(partition))
        self.stats["kept"] += kept
        return kept

    def sync(self, partition: str) -> None:
        """Flush and fsync the files this partition wrote since its last sync (once each)."""
        with self.lock:
            for path in sorted(self._dirty.pop(partition, ())):
                fh = self._open.get(path)
                if fh is None:          # closed by the LRU, which synced it
                    continue
                fh.flush()
                os.fsync(fh.fileno())
                self.fsyncs += 1

    def close(self) -> None:
        with self.lock:
            for fh in self._open.values():
                fh.flush()
                os.fsync(fh.fileno())
                self.fsyncs += 1
                fh.close()
            self._open.clear()
            self._dirty.clear()

    # ------------------------------------------------------------------------ housekeeping
    def housekeeping(self, now: float, own_only: bool = False) -> None:
        """gzip hourly files older than gzip_after_hours (closing them first) and delete files
        older than retention_hours. Hours are read from the file names. consume() calls it
        about once a minute. A late record for an hour already gzipped recreates the .jsonl;
        the next pass appends it to the .gz as a further gzip member (gzip readers read every
        member), so nothing is overwritten. `own_only`: only the partitions this sink wrote
        (several consumer processes share one folder)."""
        if not (self.gzip_after_hours or self.retention_hours):
            return
        with self.lock:
            for f in sorted(self.out.iterdir()):
                name = f.name[:-3] if f.name.endswith(".gz") else f.name
                m = _FILE_RE.match(name)
                if not m:
                    continue
                if own_only and m["part"] not in self.partitions:
                    continue
                hour = datetime.strptime(m["hour"], "%Y%m%dT%H").replace(tzinfo=timezone.utc)
                age_h = (now - hour.timestamp()) / 3600.0 - 1.0   # the hour has fully passed
                if self.retention_hours and age_h >= self.retention_hours:
                    self._close_path(f)
                    f.unlink(missing_ok=True)
                    self.stats["files_deleted"] += 1
                elif self.gzip_after_hours and age_h >= self.gzip_after_hours \
                        and not f.name.endswith(".gz"):
                    self._close_path(f)
                    with open(f, "rb") as src, gzip.open(f"{f}.gz", "ab") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    f.unlink()
                    self.stats["files_gzipped"] += 1

    def _close_path(self, path: Path) -> None:
        fh = self._open.pop(path, None)
        if fh is not None:
            fh.flush()
            os.fsync(fh.fileno())
            fh.close()
            for paths in self._dirty.values():
                paths.discard(path)


# ------------------------------------------------------------------------------ replay

def _rec_time(rec: dict) -> float | None:
    return parse_time(rec.get("time") or rec.get("Time") or rec.get("TimeGenerated"))


def _sink_files(out_dir: str | Path) -> list[tuple[float, Path]]:
    """(hour start, path) of every sink file (.jsonl or .jsonl.gz), hour order."""
    out: list[tuple[float, Path]] = []
    d = Path(out_dir)
    if not d.is_dir():
        return out
    for f in d.iterdir():
        name = f.name[:-3] if f.name.endswith(".gz") else f.name
        m = _FILE_RE.match(name)
        if m:
            hour = datetime.strptime(m["hour"], "%Y%m%dT%H").replace(tzinfo=timezone.utc)
            out.append((hour.timestamp(), f))
    out.sort(key=lambda t: (t[0], t[1].name))
    return out


def _file_records(path: Path, since: float) -> Iterator[tuple[float, int, dict]]:
    from .parser import iter_records
    for i, rec in enumerate(iter_records([path])):
        ts = _rec_time(rec)
        if ts is not None and ts >= since:
            yield ts, i, rec


def replay(out_dir: str | Path, window: float, feed: Callable[[list[dict]], None],
           batch: int = 5_000) -> tuple[int, float | None]:
    """Feed the sink's records of the last `window` seconds (of record time, before the newest
    record in the sink) to `feed`, in time order (a heap merge of the files, each read as a
    stream). `watch` calls it on start with idle_gap + lateness: the Event Hub checkpoint
    moves while sessions are still open in memory only, so after a restart their earlier
    events are in the sink files but would never be fed again. Returns (records fed, the
    window's start or None when the sink is empty). Records also re-delivered by Event Hub
    (written after the last checkpoint) are dropped by the pipeline's de-duplication."""
    files = _sink_files(out_dir)
    if not files:
        return 0, None
    last_hour = files[-1][0]
    newest = None
    for h, f in files:
        if h == last_hour:
            for ts, _, _ in _file_records(f, float("-inf")):
                if newest is None or ts > newest:
                    newest = ts
    if newest is None:
        return 0, None
    since = newest - float(window)
    use = [f for h, f in files if h + 3600.0 > since]
    streams = [_file_records(f, since) for f in use]
    n = 0
    buf: list[dict] = []
    for _, _, rec in heapq.merge(*streams, key=lambda t: (t[0], t[1])):
        buf.append(rec)
        if len(buf) >= batch:
            feed(buf)
            n += len(buf)
            buf = []
    if buf:
        feed(buf)
        n += len(buf)
    return n, since


# ------------------------------------------------------------------------------ the client

def _event_body(event) -> str | bytes:
    try:
        return event.body_as_str(encoding="utf-8")
    except (TypeError, ValueError):
        return b"".join(event.body)


def make_client(*, eventhub: str, consumer_group: str = "$Default", namespace: str | None = None,
                connection_string: str | None = None, checkpoint_account_url: str | None = None,
                checkpoint_container: str | None = None,
                checkpoint_connection_string: str | None = None):  # pragma: no cover - Azure
    """An EventHubConsumerClient (entraprint's): Entra auth with --namespace, else a connection
    string; a Blob checkpoint store when a container is given."""
    try:
        from azure.eventhub import EventHubConsumerClient
    except ImportError as e:
        raise SystemExit("azure-eventhub is not installed: pip install 'webprint[eventhub]'") from e

    store = None
    credential = None
    if checkpoint_container and (checkpoint_account_url or checkpoint_connection_string):
        from azure.eventhub.extensions.checkpointstoreblob import BlobCheckpointStore
        if checkpoint_connection_string:
            store = BlobCheckpointStore.from_connection_string(checkpoint_connection_string,
                                                               checkpoint_container)
        else:
            from azure.identity import DefaultAzureCredential
            credential = DefaultAzureCredential()
            store = BlobCheckpointStore(checkpoint_account_url, checkpoint_container,
                                        credential=credential)

    connection_string = connection_string or os.environ.get("EVENTHUB_CONNECTION_STRING")
    if namespace:
        from azure.identity import DefaultAzureCredential
        return EventHubConsumerClient(namespace, eventhub, consumer_group,
                                      credential or DefaultAzureCredential(),
                                      checkpoint_store=store)
    if connection_string:
        return EventHubConsumerClient.from_connection_string(
            connection_string, consumer_group=consumer_group, eventhub_name=eventhub,
            checkpoint_store=store)
    raise SystemExit("give --namespace (Entra auth) or --connection-string / "
                     "EVENTHUB_CONNECTION_STRING")


class _Partition:
    """Checkpoint bookkeeping of one partition."""
    __slots__ = ("ctx", "pending", "since", "last")

    def __init__(self, ctx, now: float) -> None:
        self.ctx, self.pending, self.since, self.last = ctx, 0, now, None


def consume(client, sink: JsonlSink | None, *, starting_position: str = "@latest",
            max_seconds: float | None = None, max_batch_size: int = 300, prefetch: int = 600,
            max_wait_time: float = 5.0, checkpoint_events: int = 10_000,
            checkpoint_seconds: float = 10.0,
            on_records: Callable[[list[dict]], None] | None = None, log=print,
            partition_ids: Sequence[str] | None = None, clock=time.monotonic,
            housekeeping_seconds: float = 60.0, housekeeping_own_only: bool = False,
            wall_clock=time.time) -> Counter:
    """receive_batch per partition until interrupted (or for max_seconds). Per batch: write to
    the sink (if any), then on_records(redacted records) (`watch` feeds its pipeline here). Per
    partition, after checkpoint_events events or checkpoint_seconds, whichever comes first:
    sink.sync(partition), then update the checkpoint to the last event written. Ctrl-C (and the
    end of max_seconds) syncs and checkpoints what was written before returning.
    `partition_ids` restricts this consumer to those partitions (consume_processes without a
    checkpoint store).

    The SDK calls back from one thread per partition: on_records is called under a lock, never
    concurrently, so a caller's pipeline needs no locking of its own. The sink's housekeeping
    (gzip_after_hours, retention_hours) runs from the callbacks at most every
    housekeeping_seconds, and once at the first batch."""
    start_pos = "-1" if starting_position in ("earliest", "-1", "@earliest") else "@latest"
    parts: dict[str, _Partition] = {}
    stats: Counter = sink.stats if sink is not None else Counter()
    lock = threading.Lock()
    rec_lock = threading.Lock()          # on_records: one batch at a time
    hk_lock = threading.Lock()
    hk_last = [None]

    def housekeeping() -> None:
        if sink is None or not (sink.gzip_after_hours or sink.retention_hours):
            return
        now = clock()
        if hk_last[0] is not None and now - hk_last[0] < housekeeping_seconds:
            return
        if not hk_lock.acquire(blocking=False):
            return                        # another partition thread is at it
        try:
            hk_last[0] = now
            sink.housekeeping(wall_clock(), own_only=housekeeping_own_only)
        except OSError as e:
            stats["housekeeping_errors"] += 1
            log(f"warning: housekeeping failed: {e!r}")
        finally:
            hk_lock.release()

    def checkpoint(pid: str, st: _Partition) -> None:
        if st.last is None:
            return
        if sink is not None:
            sink.sync(pid)
        st.ctx.update_checkpoint(st.last)
        stats["checkpoints"] += 1
        st.pending, st.since, st.last = 0, clock(), None

    def on_batch(partition_context, events):
        pid = str(partition_context.partition_id)
        with lock:
            st = parts.get(pid)
            if st is None:
                st = parts[pid] = _Partition(partition_context, clock())
        st.ctx = partition_context
        if events:
            bodies = [_event_body(e) for e in events]
            got: list[dict] | None = [] if on_records is not None else None
            if sink is not None:
                kept = sink.write_bodies(bodies, pid, collect=got)
            else:
                kept = 0
                for b in bodies:
                    try:
                        recs = records_from_body(b, stats)
                    except ValueError:
                        stats["bad_messages"] += 1
                        continue
                    kept += len(recs)
                    if got is not None:
                        got.extend(redact_record(r) for r in recs)
            if got:
                with rec_lock:
                    on_records(got)
            stats["events"] += len(events)
            st.pending += len(events)
            st.last = events[-1]
            log(f"partition {pid}: {len(events)} messages, {kept} records")
        if st.pending and (st.pending >= checkpoint_events
                           or clock() - st.since >= checkpoint_seconds):
            checkpoint(pid, st)
        housekeeping()

    def on_error(partition_context, error):
        pid = partition_context.partition_id if partition_context else "-"
        stats["errors"] += 1
        log(f"warning: partition {pid}: {error!r}")

    kwargs = dict(on_event_batch=on_batch, on_error=on_error, starting_position=start_pos,
                  max_batch_size=max_batch_size, max_wait_time=max_wait_time, prefetch=prefetch)
    timer = None
    if max_seconds:
        timer = threading.Timer(max_seconds, client.close)
        timer.daemon = True
        timer.start()
    try:
        with client:
            if partition_ids:
                threads = [threading.Thread(target=client.receive_batch, daemon=True,
                                            kwargs=dict(kwargs, partition_id=str(p)))
                           for p in partition_ids]
                for t in threads:
                    t.start()
                for t in threads:
                    while t.is_alive():
                        t.join(0.5)
            else:
                client.receive_batch(**kwargs)
    except KeyboardInterrupt:
        log("interrupted: syncing files and checkpointing")
    finally:
        if timer is not None:
            timer.cancel()
        for pid, st in sorted(parts.items()):
            try:
                checkpoint(pid, st)
            except Exception as e:  # noqa: BLE001 - the client may be closed; files are synced
                log(f"warning: partition {pid}: final checkpoint failed: {e!r}")
    return stats


def assign_partitions(partition_ids: Sequence[str], n: int, k: int) -> list[str]:
    """Partitions of process k of n without a checkpoint store: those whose number i (the id
    when numeric, else its index in sorted order) has i % n == k."""
    ids = sorted((str(p) for p in partition_ids), key=lambda p: (not p.isdigit(),
                                                                  int(p) if p.isdigit() else 0, p))
    return [p for idx, p in enumerate(ids) if (int(p) if p.isdigit() else idx) % n == k]


def _consume_worker(k: int, n: int, client_kwargs: dict, sink_kwargs: dict,
                    consume_kwargs: dict, queue, factory=None) -> None:
    """One consumer process. Always reports to the parent: (k, stats, None) when consume
    returned, (k, stats so far, error text) when anything failed (a bad credential in
    make_client included)."""
    stats: Counter = Counter()
    err = None
    sink = None
    try:
        client = (factory or make_client)(**client_kwargs)
        sink = JsonlSink(**sink_kwargs) if sink_kwargs else None
        part_ids = None
        if not client_kwargs.get("checkpoint_container"):
            part_ids = assign_partitions(client.get_partition_ids(), n, k)
        stats = consume(client, sink, partition_ids=part_ids, housekeeping_own_only=True,
                        **consume_kwargs)
    except BaseException as e:  # noqa: BLE001 - reported to the parent, which raises it
        err = f"{type(e).__name__}: {e}"
        if sink is not None:
            stats = sink.stats
    finally:
        try:
            if sink is not None:
                sink.close()
        finally:
            queue.put((k, dict(stats), err))


def _collect(procs, queue, poll: float = 1.0, grace: float = 30.0) -> Counter:
    """Wait for every consumer process's report. A process that exits without one (killed),
    or reports an error, stops the others and raises RuntimeError; Ctrl-C lets them checkpoint
    (they get the same SIGINT) for up to `grace` seconds, then stops them."""
    import queue as _q
    total: Counter = Counter()
    done: set[int] = set()
    errors: list[str] = []
    n = len(procs)

    def take(block_s: float) -> bool:
        try:
            k, st, err = queue.get(timeout=block_s)
        except _q.Empty:
            return False
        done.add(k)
        total.update(st)
        if err:
            errors.append(f"consumer {k}: {err}")
        return True

    def stop_all() -> None:
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join(5)

    try:
        while len(done) < n and not errors:
            if take(poll):
                continue
            dead = [k for k, p in enumerate(procs) if k not in done and p.exitcode is not None]
            if dead:
                while take(0.5):              # a report may still be in the pipe
                    pass
                lost = [k for k in dead if k not in done]
                if lost:
                    errors.extend(f"consumer {k} exited with code {procs[k].exitcode} "
                                  "without reporting" for k in lost)
    except KeyboardInterrupt:
        end = time.monotonic() + grace
        try:
            while len(done) < n and time.monotonic() < end:
                take(0.5)
                if all(p.exitcode is not None for k, p in enumerate(procs) if k not in done):
                    while take(0.5):
                        pass
                    break
        except KeyboardInterrupt:
            pass
        stop_all()
        return total
    if errors:
        stop_all()
        raise RuntimeError("; ".join(errors))
    for p in procs:
        p.join()
    return total


def consume_processes(n: int, client_kwargs: dict, sink_kwargs: dict,
                      **consume_kwargs) -> Counter:  # pragma: no cover - needs Azure
    """`consume --processes N`: N processes in one consumer group. With a Blob checkpoint store
    the SDK balances partitions between them; without one, process k takes the partitions i
    with i % N == k. Their counters are added up when they stop."""
    import multiprocessing as mp
    if n <= 1:
        client = make_client(**client_kwargs)
        sink = JsonlSink(**sink_kwargs) if sink_kwargs else None
        try:
            return consume(client, sink, **consume_kwargs)
        finally:
            if sink is not None:
                sink.close()
    consume_kwargs.pop("on_records", None)        # callbacks do not cross processes
    consume_kwargs.pop("log", None)
    ctx = mp.get_context("spawn")
    queue = ctx.Queue()
    procs = [ctx.Process(target=_consume_worker, args=(k, n, client_kwargs, sink_kwargs,
                                                       consume_kwargs, queue))
             for k in range(n)]
    for p in procs:
        p.start()
    return _collect(procs, queue)
