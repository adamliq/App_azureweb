"""Event Hub consumer: hourly per-partition files, redaction, category filter, write-then-
checkpoint in bulk, one fsync per file per checkpoint, the handle cap, replay de-duplication,
partition assignment. Runs against fakes of the azure-eventhub client (no network)."""
from __future__ import annotations

import copy
import json
from collections import Counter
from pathlib import Path

import pytest

import _parser_standins

_parser_standins.install()

from webprint import eventhub  # noqa: E402
from webprint.config import Config  # noqa: E402
from webprint.eventhub import JsonlSink, assign_partitions, consume  # noqa: E402
from webprint.parser import read_items  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "sample.json"


def sample() -> list[dict]:
    recs = json.loads(FIXTURE.read_text())
    for i, r in enumerate(recs):                       # one hour, a few seconds apart
        r["time"] = f"2026-12-14T02:15:0{i}.5Z"
    recs[3]["properties"]["Cookie"] = "ASP.NET_SessionId=s3cr3t"
    return recs


class Event:
    def __init__(self, body: str) -> None:
        self.body_text = body

    def body_as_str(self, encoding="utf-8"):
        return self.body_text


class Ctx:
    def __init__(self, pid, log):
        self.partition_id, self.log = pid, log

    def update_checkpoint(self, event):
        self.log.append(("checkpoint", self.partition_id, event.body_text[:20]))


class Client:
    """Calls on_event_batch with scripted (partition, events) batches, then returns."""

    def __init__(self, batches, log):
        self.batches, self.log, self.closed = batches, log, False
        self.kwargs = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.closed = True

    def close(self):
        self.closed = True

    def receive_batch(self, on_event_batch, on_error, partition_id=None, **kw):
        self.kwargs = kw
        ctxs = {}
        for pid, events in self.batches:
            if partition_id is not None and pid != partition_id:
                continue
            ctx = ctxs.setdefault(pid, Ctx(pid, self.log))
            on_event_batch(ctx, events)


@pytest.fixture()
def fsync_log(monkeypatch):
    log = []
    real = eventhub.os.fsync

    def fsync(fd):
        log.append(("fsync", fd))
        real(fd)
    monkeypatch.setattr(eventhub.os, "fsync", fsync)
    return log


def body(recs) -> str:
    return json.dumps({"records": recs})


def test_sink_files_redaction_and_categories(tmp_path):
    recs = sample()
    recs.append({"time": "2026-12-14T02:20:00Z", "category": "AuditLogs", "properties": {}})
    sink = JsonlSink(tmp_path, Config(categories=["afd", "waf", "app"], extra_categories=[]))
    kept = sink.write_bodies([body(recs), b"not json"], partition="3")
    sink.close()
    assert kept == 3 and sink.stats["skipped_records"] == 2 and sink.stats["bad_messages"] == 1
    files = sorted(p.name for p in tmp_path.iterdir())
    assert files == ["web-20261214T02-p3.jsonl"]
    text = (tmp_path / files[0]).read_text()
    assert "s3cr3t" not in text and len(text.splitlines()) == 3
    assert "1=1" not in text.splitlines()[0]          # AFD query value (WAF match values stay)
    assert sink.path_for(recs[0], "7").name == "web-20261214T02-p7.jsonl"


def test_write_then_checkpoint_in_bulk(tmp_path, fsync_log):
    recs = sample()
    log = fsync_log
    batches = [("0", [Event(body(recs[:2])), Event(body(recs[2:]))]),
               ("1", [Event(body(recs[:1]))]),
               ("0", [Event(body(recs[:1])), Event(body(recs[1:2]))]),
               ("0", [Event(body(recs[2:3]))])]
    sink = JsonlSink(tmp_path, Config())
    client = Client(batches, log)
    stats = consume(client, sink, checkpoint_events=3, checkpoint_seconds=1e9, log=lambda m: None,
                    clock=lambda: 0.0)
    cps = [e for e in log if e[0] == "checkpoint"]
    # partition 0: 2 events (no checkpoint), +2 = 4 >= 3 -> checkpoint; +1 at the end (final)
    # partition 1: one event, checkpointed at the end
    assert [c[1] for c in cps] == ["0", "0", "1"]
    first_cp = log.index(cps[0])
    assert any(e[0] == "fsync" for e in log[:first_cp])           # files synced first
    assert stats["checkpoints"] == 3 and client.kwargs["max_batch_size"] == 300
    assert client.kwargs["prefetch"] == 600
    # one fsync per file per checkpoint: partition 0 has one file, synced twice in all
    # (once per checkpoint), partition 1 once
    assert sum(1 for e in log if e[0] == "fsync") == 3
    sink.close()


def test_checkpoint_by_seconds(tmp_path):
    recs = sample()
    log = []
    now = [0.0]

    def clock():
        now[0] += 11.0
        return now[0]
    batches = [("0", [Event(body(recs[:1]))]), ("0", [Event(body(recs[1:2]))])]
    consume(Client(batches, log), JsonlSink(tmp_path, Config()), checkpoint_events=10_000,
            checkpoint_seconds=10.0, log=lambda m: None, clock=clock)
    # each batch is more than checkpoint_seconds after the last checkpoint
    assert len([e for e in log if e[0] == "checkpoint"]) == 2


def test_on_records_without_sink():
    recs = sample()
    got = []
    consume(Client([("0", [Event(body(recs))])], []), None, on_records=got.extend,
            log=lambda m: None)
    assert len(got) == 4 and "s3cr3t" not in json.dumps(got)


def test_handle_cap_and_replay_dedup(tmp_path):
    recs = sample()
    hours = []
    for h in range(4):
        r = copy.deepcopy(recs)
        for i, x in enumerate(r):
            x["time"] = f"2026-12-14T0{h}:15:0{i}.5Z"
            if "trackingReference" in x["properties"]:
                x["properties"]["trackingReference"] += str(h)
        hours.append(body(r))
    sink = JsonlSink(tmp_path, Config(), max_open=2)
    sink.write_bodies(hours, "0")
    assert len(sink._open) <= 2 and sink.stats["files_closed"] >= 2
    sink.write_bodies(hours[:2], "0")                  # a crash replays two messages
    sink.sync("0")
    sink.close()
    assert len(list(tmp_path.iterdir())) == 4
    st = Counter()
    items = list(read_items([tmp_path], Config(), st))
    assert len(items) == 16 and st["duplicates"] == 8


def test_housekeeping(tmp_path):
    sink = JsonlSink(tmp_path, Config(), gzip_after_hours=2, retention_hours=48)
    for name in ("web-20261214T00-p0.jsonl", "web-20261216T00-p0.jsonl", "x-20261210T00-p1.jsonl",
                 "other.txt"):
        (tmp_path / name).write_text("{}\n")
    now = 1_797_220_800.0 + 3600 * 5          # 2026-12-14T05:00Z... plus two days below
    now += 2 * 86400
    sink.housekeeping(now)
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["other.txt", "web-20261216T00-p0.jsonl.gz"]


def test_assign_partitions():
    ids = [str(i) for i in range(8)]
    parts = [assign_partitions(ids, 3, k) for k in range(3)]
    assert parts == [["0", "3", "6"], ["1", "4", "7"], ["2", "5"]]
    assert sorted(sum(parts, [])) == sorted(ids)
    assert assign_partitions(["b", "a"], 2, 0) == ["a"]


def test_consume_restricted_partitions(tmp_path):
    recs = sample()
    batches = [("0", [Event(body(recs[:1]))]), ("1", [Event(body(recs[1:2]))]),
               ("2", [Event(body(recs[2:3]))])]
    log = []
    sink = JsonlSink(tmp_path, Config())
    consume(Client(batches, log), sink, partition_ids=["0", "2"], log=lambda m: None)
    sink.close()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["web-20261214T02-p0.jsonl",
                                                          "web-20261214T02-p2.jsonl"]
