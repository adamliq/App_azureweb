#!/usr/bin/env python3
"""Send the synthetic estate to Splunk's HTTP Event Collector in the three Event Hub shapes.

    python3 splunk/docker/load.py --token T --via-docker wp-https DIR/baseline.jsonl ...

Every input line is one Event Hub message body (``webprint synth`` writes them). Bodies are
indexed into ``index=azure sourcetype=mscs:azure:eventhub`` with each record's own time (no
shift: the IR windows are absolute), in the shapes the macros must all read
(splunk/DESIGN.md section 6.2):

* shape A, one record per event (most records);
* shape B, ``{"body": record, "x-opt-...": ...}`` as the Microsoft Cloud Services add-on
  writes a split record (every tenth record of a body, ``source=webprint:shapeB``);
* shape C, a whole message body (every tenth body, ``source=webprint:shapeC``).

``--big`` adds one WAF record of about 12 KB (the record `[kv] maxchars` and `[spath]
extraction_cutoff` would cut) to the live day. The shape choice is deterministic, so the
expected IR is the projection of the same files.

HEC is reached directly (``--hec``) or, when the container does not publish port 8088, through
``docker exec <name> curl`` (``--via-docker``). Standard library only.
"""
from __future__ import annotations

import argparse
import json
import ssl
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone

SOURCE = "webprint:e2e"


def _ts(value) -> float | None:
    if not isinstance(value, str):
        return None
    t = value.strip().rstrip("Z").replace("+00:00", "")
    if "." in t:
        head, frac = t.split(".", 1)
        t = head + "." + frac[:6]
    try:
        return datetime.fromisoformat(t).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _rec_time(rec: dict) -> float | None:
    for k in ("time", "Time", "TimeGenerated"):
        t = _ts(rec.get(k))
        if t is not None:
            return t
    p = rec.get("properties")
    if isinstance(p, dict):
        for k in ("Timestamp", "TimeGenerated", "timeGenerated", "createdDateTime",
                  "activityDateTime"):
            t = _ts(p.get(k))
            if t is not None:
                return t
    return None


def _records(body) -> list:
    if isinstance(body, dict) and "records" in body and "category" not in body:
        return [r for r in body["records"] if isinstance(r, dict)]
    if isinstance(body, list):
        return [r for r in body if isinstance(r, dict)]
    return [body] if isinstance(body, dict) else []


def big_waf_record(t: str) -> dict:
    """A WAF record of about 12 KB: the details text pushes it past 10 240 characters."""
    return {"time": t, "resourceId": "/SUBSCRIPTIONS/5F1C2B3A-0D4E-4F6A-9B8C-7D6E5F4A3B2C/"
            "RESOURCEGROUPS/RG-SHOP/PROVIDERS/MICROSOFT.CDN/PROFILES/SHOP-FD",
            "category": "FrontDoorWebApplicationFirewallLog",
            "operationName": "Microsoft.Cdn/Profiles/WebApplicationFirewallLog/Write",
            "properties": {"clientIP": "203.0.113.250", "clientPort": "50001",
                           "socketIP": "203.0.113.250",
                           "requestUri": "https://www.contoso-shop.test:443/search?q=big",
                           "ruleName": "Microsoft_DefaultRuleSet-2.1-SQLI-942100",
                           "policy": "shop-waf", "action": "AnomalyScoring",
                           "host": "www.contoso-shop.test", "trackingReference": "big-12kb-ref",
                           "policyMode": "prevention",
                           "details": {"msg": "SQL injection", "data": "x" * 11500,
                                       "matches": [{"matchVariableName": "QueryParamValue:q",
                                                    "matchVariableValue": "' or 1=1 --"}]}}}


def events(paths: list[str], index: str, sourcetype: str, big: bool):
    """(HEC event JSON) for every body of the files, in file order."""
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            for bi, line in enumerate(fh):
                if not line.strip():
                    continue
                body = json.loads(line)
                recs = _records(body)
                times = [t for t in (_rec_time(r) for r in recs) if t is not None]
                if not times:
                    continue
                if bi % 10 == 1:                                     # shape C: the body
                    yield {"time": round(min(times), 6), "index": index,
                           "sourcetype": sourcetype, "source": SOURCE + ":shapeC",
                           "host": "eventhub", "event": body}
                    continue
                for ri, r in enumerate(recs):
                    t = _rec_time(r)
                    if t is None:
                        t = min(times)
                    if ri % 10 == 3:                                 # shape B: under "body"
                        ev = {"body": r, "x-opt-sequence-number": bi * 1000 + ri,
                              "x-opt-enqueued-time": round(t * 1000)}
                        src = SOURCE + ":shapeB"
                    else:                                            # shape A
                        ev, src = r, SOURCE + ":shapeA"
                    yield {"time": round(t, 6), "index": index, "sourcetype": sourcetype,
                           "source": src, "host": "eventhub", "event": ev}
    if big:
        r = big_waf_record("2026-12-14T12:00:00.0000000Z")
        yield {"time": _rec_time(r), "index": index, "sourcetype": sourcetype,
               "source": SOURCE + ":big", "host": "eventhub", "event": r}


class Sender:
    def __init__(self, hec: str, token: str, via_docker: str | None):
        self.hec, self.token, self.via = hec, token, via_docker
        self.ctx = ssl._create_unverified_context()

    def send(self, payload: bytes) -> None:
        if self.via:
            p = subprocess.run(
                ["docker", "exec", "-i", self.via, "curl", "-sk",
                 "-H", f"Authorization: Splunk {self.token}", "--data-binary", "@-",
                 "https://localhost:8088/services/collector/event"],
                input=payload, capture_output=True)
            if p.returncode != 0 or b'"code":0' not in p.stdout:
                raise SystemExit(f"HEC refused a batch: {p.stdout[:300]!r} {p.stderr[:300]!r}")
            return
        req = urllib.request.Request(self.hec, payload,
                                     {"Authorization": "Splunk " + self.token})
        with urllib.request.urlopen(req, context=self.ctx, timeout=120) as resp:
            if resp.status != 200:
                raise SystemExit(f"HEC refused a batch: {resp.status}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("bodies", nargs="+")
    ap.add_argument("--hec", default="https://localhost:8088/services/collector/event")
    ap.add_argument("--token", required=True)
    ap.add_argument("--via-docker", metavar="CONTAINER")
    ap.add_argument("--index", default="azure")
    ap.add_argument("--sourcetype", default="mscs:azure:eventhub")
    ap.add_argument("--big", action="store_true", help="add the 12 KB WAF record")
    ap.add_argument("--batch-bytes", type=int, default=4 << 20)
    a = ap.parse_args(argv)
    s = Sender(a.hec, a.token, a.via_docker)
    buf: list[bytes] = []
    size = n = 0
    shapes: dict[str, int] = {}
    for ev in events(a.bodies, a.index, a.sourcetype, a.big):
        b = json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass")
        shapes[ev["source"]] = shapes.get(ev["source"], 0) + 1
        buf.append(b)
        size += len(b) + 1
        n += 1
        if size >= a.batch_bytes:
            s.send(b"\n".join(buf))
            buf, size = [], 0
    if buf:
        s.send(b"\n".join(buf))
    print(json.dumps({"events": n, "by_source": dict(sorted(shapes.items()))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
