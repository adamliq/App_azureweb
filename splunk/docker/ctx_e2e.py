"""Splunk context end to end on the docker Splunk (DESIGN.md 28, design ctx 13.3 and 14.3).

Enterprise Security is not installed: the test-only app `webprint_es_stub/` stands in for the
ES objects (indexes notable, risk, threat_activity; the ip_intel KV lookup with CIDR(ip); a
`notable` macro that starts with `get_notable_index` and joins a review-state KV collection).

    python3 splunk/docker/ctx_e2e.py seed  --work DIR             # step 4e
    node    splunk/docker/ctx_e2e.mjs      --work DIR             # step 5c (ContextFetcher)
    python3 splunk/docker/ctx_e2e.py check --work DIR --results R # step 5d (gates 14.3, truth, parity)
    python3 splunk/docker/ctx_e2e.py page  --work DIR --results R # after ctx_page_e2e.cjs (step 6b)

`seed` installs the stub app (once, with a restart), creates the roles `wp_plain` (no imported
roles: no ES object, design P8) and `wp_time` (imports user, srchTimeWin 30 days, C14), and
seeds deterministic data (random seed 42) over the live day's client addresses:

* notables in stash form (`collect`), adversarial spellings, a self notable, a TI-derived rule,
  review states (closed, in progress, owners admin / another user / unassigned), 60,000 noise
  notables; two non-stash notables posted raw (an unquoted `src=a` and a comma-joined
  `src="b,c"`, C3); IPv6 spellings of 2001:db8::150 (C4);
* risk events (risk_object and threat_object, `n/a` scores), 40,000 noise events;
* threat_activity matches;
* ip_intel: 200,000 bulk bare rows and 2,750 bulk ranges first, then the hits LAST (C2), with
  `disabled`, dash, IPv6, mapped, too-broad, injection and invalid rows.

`check` runs the 14.3 gates that need no browser and compares the Node ContextFetcher's inputs
(step 5c) with the seed's ground truth; then Python `ir.run(context_input=...)` against the JS
engine (`tools/parity_dump.mjs --context-input`) on the same input: canonical reports
byte-identical, WEB-031 on the fed addresses, `report.assets` unchanged by the context.
`page` compares the page's canonical report (context fetched live in Splunk Web) with Python's
on the page's own exported input. Exit 1 on any failed check.
"""
from __future__ import annotations

import argparse
import base64
import calendar
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import os
import random
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from webprint import context as C  # noqa: E402
from webprint import context_spl as S  # noqa: E402
from webprint import ir  # noqa: E402

API = os.environ.get("API", "https://localhost:8089")
NAME = os.environ.get("NAME", "wp-https")
PASS = os.environ.get("SPLUNK_PASSWORD", "Webprint-test-1")
STUB = "webprint_es_stub"
W0 = calendar.timegm((2026, 12, 14, 0, 0, 0))
W1 = W0 + 86400
FW = (W0 - 3600, W1 + 3600)
_CTX = ssl._create_unverified_context()
TARGET_IP = "203.0.113.150"
V6 = "2001:db8::150"
RULES = ["Threat - Web Uploads to Non-corporate Sites - Rule", "Network - Unusual Volume of Network Activity - Rule",
         "Access - Brute Force Access Behavior Detected - Rule", "Endpoint - Suspicious Process - Rule",
         "Web - SQL Injection Detected - Rule"]
SELF_RULE = "Webprint - threat_intel_ip - Rule"
TI_RULE = "Threat - Threat Activity Detected - Rule"
NS_RULE = "Network - Non-stash Writer - Rule"
URG = ["critical", "high", "medium", "low", "informational", ""]

checks: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    checks.append((name, bool(ok), str(detail)))
    print(f"[ctx_e2e] {'PASS' if ok else 'FAIL'} {name}{' - ' + str(detail) if detail else ''}", flush=True)
    return bool(ok)


# ---------------------------------------------------------------------------------- REST

def req(path, data=None, method=None, user=("admin", None), body=None, ctype=None, timeout=900):
    u, pw = user[0], user[1] or PASS
    if body is None and data is not None:
        body = urllib.parse.urlencode(data, doseq=True).encode()
    r = urllib.request.Request(API + path, data=body, method=method)
    r.add_header("Authorization", "Basic " + base64.b64encode(f"{u}:{pw}".encode()).decode())
    if ctype:
        r.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(r, context=_CTX, timeout=timeout) as f:
            t = f.read().decode()
            st = f.status
    except urllib.error.HTTPError as e:
        t, st = e.read().decode(), e.code
    try:
        return st, (json.loads(t) if t.strip() else None)
    except ValueError:
        return st, t


def job(spl, ns=f"/servicesNS/admin/{STUB}", user=("admin", None), **params):
    """A normal search job: (seconds, rows, messages, content); rows None when the POST failed."""
    t0 = time.time()
    p = {"search": spl if spl.lstrip().startswith(("|", "search")) else "search " + spl,
         "output_mode": "json", "exec_mode": "normal", "ttl": "300"}
    p.update({k: str(v) for k, v in params.items()})
    st, j = req(ns + "/search/jobs", p, user=user)
    if st >= 300:
        return time.time() - t0, None, j, None
    sid = j["sid"]
    while True:
        st, d = req(f"{ns}/search/jobs/{sid}?output_mode=json", user=user)
        c = d["entry"][0]["content"]
        if c["isDone"] or c["isFailed"]:
            break
        time.sleep(0.1)
    dt = time.time() - t0
    # paged as ContextFetcher.results: one request returns at most maxresultrows (50,000)
    rows, total = [], int(c.get("resultCount") or 0)
    while True:
        st, r = req(f"{ns}/search/v2/jobs/{sid}/results?output_mode=json"
                    f"&offset={len(rows)}&count=50000", user=user)
        if not isinstance(r, dict):
            rows = None
            break
        got = r.get("results", [])
        rows.extend(got)
        if not got or len(rows) >= total:
            break
    msgs = c.get("messages") or []
    req(f"{ns}/search/jobs/{sid}?output_mode=json", method="DELETE", user=user)
    return dt, rows, msgs, c


def one(spl, **kw):
    dt, rows, msgs, c = job(spl, **kw)
    if rows is None:
        raise RuntimeError(f"search failed: {msgs}")
    return rows


def set_macro(name: str, definition: str) -> None:
    st, j = req(f"/servicesNS/nobody/{STUB}/configs/conf-macros/{name}", {"definition": definition, "output_mode": "json"})
    if st >= 300:
        raise RuntimeError(f"macro {name}: HTTP {st} {str(j)[:200]}")


def set_match_type(mt: str) -> None:
    st, j = req(f"/servicesNS/nobody/{STUB}/configs/conf-transforms/ip_intel", {"match_type": mt, "output_mode": "json"})
    if st >= 300:
        raise RuntimeError(f"ip_intel match_type: HTTP {st} {str(j)[:200]}")


def stub_conf(app_dir: Path, conf: str, stanza: str, key: str) -> str:
    cur = None
    for line in (app_dir / "default" / f"{conf}.conf").read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            cur = line.strip("[]")
        elif cur == stanza and line.startswith(f"{key} = "):
            return line[len(key) + 3:]
    raise KeyError((conf, stanza, key))


STUB_DIR = Path(__file__).resolve().parent / STUB
NOTABLE_DEF = stub_conf(STUB_DIR, "macros", "notable", "definition")
GNI_DEF = stub_conf(STUB_DIR, "macros", "get_notable_index", "definition")


# ---------------------------------------------------------------------------------- seed

def up() -> bool:
    try:
        return req("/services/server/info?output_mode=json", timeout=10)[0] == 200
    except Exception:
        return False


def install_stub() -> None:
    if req(f"/services/apps/local/{STUB}?output_mode=json")[0] == 200:
        return
    print("[ctx_e2e] installing the ES stub app and restarting", flush=True)
    subprocess.run(["docker", "cp", str(STUB_DIR), f"{NAME}:/opt/splunk/etc/apps/{STUB}"], check=True)
    subprocess.run(["docker", "exec", "-u", "root", NAME, "chown", "-R", "splunk:splunk", f"/opt/splunk/etc/apps/{STUB}"], check=True)
    req("/services/server/control/restart", {}, method="POST")
    time.sleep(20)
    for _ in range(120):
        if up():
            break
        time.sleep(5)


def ensure_roles() -> None:
    roles = {
        # design P8: no imported roles, only azure; no read on any ES object
        "wp_plain": {"imported_roles": "", "srchIndexesAllowed": "azure", "srchIndexesDefault": "azure",
                     "capabilities": ["search", "rest_properties_get", "list_settings", "get_metadata", "list_inputs"]},
        # C14: a role whose time window is 30 days (the look-back is 90)
        "wp_time": {"imported_roles": "user", "srchTimeWin": "2592000", "srchIndexesAllowed": "*"},
    }
    for name, attrs in roles.items():
        st, _ = req(f"/services/authorization/roles/{name}?output_mode=json")
        path = "/services/authorization/roles" + ("" if st == 404 else f"/{name}")
        data = dict(attrs)
        if st == 404:
            data["name"] = name
        data["output_mode"] = "json"
        st2, j = req(path, data)
        if st2 >= 300:
            raise RuntimeError(f"role {name}: HTTP {st2} {str(j)[:300]}")
        st, _ = req(f"/services/authentication/users/{name}?output_mode=json")
        if st == 404:
            st2, j = req("/services/authentication/users", {"name": name, "password": PASS, "roles": name,
                                                             "force-change-pass": "0", "output_mode": "json"})
            if st2 >= 300:
                raise RuntimeError(f"user {name}: HTTP {st2} {str(j)[:300]}")


def window_ips(work: Path) -> list[str]:
    """The live day's client addresses by request count (the scope stand-in for seeding)."""
    f = work / "ctx" / "window_ips.json"
    if f.exists():
        return json.loads(f.read_text())
    rows = one('search `webprint_base` `webprint_web_terms` | `webprint_ctx_web_ips` '
               '| rex field=wp_cx "^(?<wp_role>[a-z]+)\\|(?<wp_ip>.+)$" | where wp_role="client" '
               '| stats count AS n BY wp_ip | sort 0 -n wp_ip | head 3000 | table wp_ip n',
               ns="/servicesNS/admin/webprint", earliest_time=FW[0], latest_time=FW[1])
    ips = [r["wp_ip"] for r in rows]
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(ips))
    return ips


def ipkey(a: str):
    x = ipaddress.ip_address(a)
    return (x.version, int(x))


def plan_seed(ips: list[str]) -> dict:
    """The deterministic seed and its ground truth (the same every run for the same estate)."""
    R = random.Random(42)
    top = [a for a in ips[:2500] if ":" not in a]
    assert TARGET_IP in top, f"{TARGET_IP} is not a top client of the live day"
    pool = [a for a in top if a != TARGET_IP]
    # the non-stash notables go on the three numerically largest addresses (never in the canary
    # of the report-scope run, which takes the first 16 IPv4 in numeric order)
    ns_ips = sorted(pool, key=ipkey)[-3:]
    pool = [a for a in pool if a not in ns_ips]
    hits = sorted(R.sample(pool, 500), key=ipkey) + [TARGET_IP]
    nb, review, truth_nb = [], [], {}
    seq = [0]

    def note(t, rule, urg, ip_truth=None, eid=None, **f):
        seq[0] += 1
        d = {"_time": int(t), "search_name": rule, "rule_name": rule.replace(" - Rule", ""), "urgency": urg,
             "orig_server": "sh1", "event_id": eid or f"wpe2e{seq[0]:07d}"}
        d.update(f)
        nb.append(d)
        for ip in ip_truth or ():
            b = "prior" if t < W0 else "in" if t < W1 else "after"
            e = truth_nb.setdefault(ip, {}).setdefault(rule, {"n": 0, "prior": 0, "in": 0, "after": 0})
            e["n"] += 1
            e[b] += 1
        return d["event_id"]

    for ip in hits:
        for _ in range(R.randint(1, 5)):
            b = R.random()
            t = W0 - R.randint(1, 80 * 86400) if b < 0.45 else (W0 + R.randint(0, 86399) if b < 0.85 else W1 + R.randint(0, 2 * 86400))
            fld = R.choice(["src", "src", "dest", "src_ip", "dest_ip"])
            eid = note(t, R.choice(RULES), R.choice(URG), [ip], **{fld: ip})
            x = R.random()
            if x < 0.15:
                review.append({"rule_id": eid, "status": "5", "owner": R.choice(["admin", "wp_other_analyst"])})
            elif x < 0.30:
                review.append({"rule_id": eid, "status": "2", "owner": R.choice(["admin", "wp_other_analyst", "unassigned"])})
    for v in ("203.0.113.150:443", " 203.0.113.150 ", "203.0.113.150\t"):
        note(W0 + 100, RULES[1], "high", [TARGET_IP], src=v)
    note(W0 + 101, RULES[1], "high", None, src="203.0.113.1500")
    note(W0 + 102, RULES[1], "high", None, src="203.0.113.150.evil")
    note(W0 + 103, 'Bad " | delete | rule <b>name</b>', "high", [TARGET_IP], eid='x" onerror=alert(1)', src=TARGET_IP)
    note(W0 + 104, RULES[0], "HIGH", [TARGET_IP], src=TARGET_IP, dest=TARGET_IP)
    note(W0 + 105, RULES[0], "", [TARGET_IP], severity="critical", src=TARGET_IP)
    note(W0 + 106, SELF_RULE, "high", [TARGET_IP], src=TARGET_IP)
    note(W0 + 107, TI_RULE, "high", [TARGET_IP], dest=TARGET_IP)
    # IPv6 spellings (C4)
    for v in ("2001:DB8:0:0::150", "[2001:db8::150]:8443", "2001:db8::0150"):
        note(W0 + 200, RULES[2], "medium", [V6], src=v)
    note(W0 + 201, RULES[2], "medium", None, src="2001:db8::151")
    for _ in range(60000):
        ip = f"10.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(1, 254)}"
        note(W0 - R.randint(0, 80 * 86400), R.choice(RULES), R.choice(URG), None, src=ip,
             dest=f"192.168.{R.randint(0, 255)}.{R.randint(1, 254)}")
    # the retention anchor: one notable older than the 90-day look-back, so P6 does not report
    # a clamped look-back for admin (wp_time's srchTimeWin does, C14)
    note(W0 - 91 * 86400, RULES[3], "low", None, src="10.0.0.1", dest="192.168.0.1")
    # non-stash (C3): posted raw, auto key=value extraction; counted only by the noterm plan
    nonstash = [f'{W0 + 300} search_name="{NS_RULE}" urgency=high src={ns_ips[0]} dest=192.168.9.9',
                f'{W0 + 301} search_name="{NS_RULE}" urgency=high src="{ns_ips[1]},{ns_ips[2]}" dest=192.168.9.9']
    truth_ns = {a: {NS_RULE: {"n": 1, "prior": 0, "in": 1, "after": 0}} for a in ns_ips}
    # risk
    rk, truth_rk = [], {}
    for ip in sorted(R.sample(pool, 300), key=ipkey) + [TARGET_IP]:
        for _ in range(R.randint(1, 4)):
            side = R.choice(["risk_object", "risk_object", "threat_object"])
            sc = R.choice([10, 20, 40, 80, "n/a"])
            rk.append({"_time": W0 - R.randint(-86399, 30 * 86400), side: ip, "risk_object_type": "system",
                       "risk_score": sc, "search_name": R.choice(RULES)})
            e = truth_rk.setdefault(ip, {"n": 0, "score": 0})
            e["n"] += 1
            if side == "risk_object" and sc != "n/a":
                e["score"] += sc
    rk.append({"_time": W0 + 5, "risk_object": "203.0.113.150:22", "risk_object_type": "system", "risk_score": 7, "search_name": RULES[2]})
    truth_rk[TARGET_IP]["n"] += 1
    truth_rk[TARGET_IP]["score"] += 7
    rk.append({"_time": W0 + 6, "risk_object": V6.upper(), "risk_object_type": "system", "risk_score": 30, "search_name": RULES[2]})
    truth_rk[V6] = {"n": 1, "score": 30}
    for _ in range(40000):
        rk.append({"_time": W0 - R.randint(0, 80 * 86400), "risk_object": f"10.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(1, 254)}",
                   "risk_object_type": "system", "risk_score": 20, "search_name": R.choice(RULES)})
    rk.append({"_time": W0 - 91 * 86400, "risk_object": "10.0.0.1", "risk_object_type": "system", "risk_score": 20, "search_name": RULES[3]})
    ta = [{"_time": W0 + 50, "threat_match_value": TARGET_IP, "threat_match_field": "src", "threat_collection": "ip_intel", "threat_key": "e2e_feed"},
          {"_time": W0 + 51, "threat_match_value": TARGET_IP, "threat_match_field": "dest", "threat_collection": "ip_intel", "threat_key": "e2e_feed"}]
    # ip_intel hits (inserted last)
    ti = []

    def t(ip, key, desc="", w=60, domain=None, **extra):
        d = {"ip": ip, "threat_key": key, "description": desc, "weight": w, "time": W0 - 86400}
        if domain:
            d["domain"] = domain
        d.update(extra)
        d["_key"] = hashlib.sha1(f"{key}|{ip}|{domain}".encode()).hexdigest()
        ti.append(d)

    t(TARGET_IP, "e2e_feed", "known scanner", 80)
    t(TARGET_IP, "other_feed", "listed twice", 40)
    exact = sorted(R.sample([a for a in top if a != TARGET_IP], 150), key=ipkey)
    for ip in exact:
        t(ip, "e2e_feed", "exact listing", R.choice([20, 60, 100]))
    others = [a for a in top if a not in exact and a != TARGET_IP]
    cidr_targets = sorted(R.sample(others, 30), key=ipkey)
    for ip in cidr_targets:
        t(str(ipaddress.ip_network(ip + "/24", strict=False)), "range_feed", "bad /24", 70)
    dis = R.choice(others)
    t(dis, "old_feed", "disabled row", 90, disabled="1")
    dash_base = ipaddress.ip_address(R.choice(others))
    t(f"{dash_base}-{dash_base + 9}", "dash_feed", "dash range", 60)
    t("198.51.100.7/16", "range_feed", "host bits set", 50)
    t("0.0.0.0/0", "broken_feed", "everything", 100)
    t("10.0.0.0/7", "broken_feed", "too broad", 100)
    t("2001:db8::/32", "v6_feed", "v6 range", 60)
    t("2001:DB8:0:0::150", "v6_feed", "v6 single, not canonical", 60)
    t("::ffff:203.0.113.9", "mapped_feed", "mapped", 60)
    t("", "domain_feed", "domain only", 60, domain="evil.example")
    t('203.0.113.150" | delete', "evil_feed", "injection attempt", 60)
    t("not-an-ip", "evil_feed", "<script>alert(1)</script>", 60)
    t("203.0.113.0/33", "evil_feed", "bad prefix", 60)
    return {"hits": hits, "ns_ips": ns_ips, "notables": nb, "review": review, "nonstash": nonstash,
            "risk": rk, "ta": ta, "ti": ti, "exact": exact + [TARGET_IP], "cidr_targets": cidr_targets,
            "disabled": dis, "truth": {"notables": truth_nb, "nonstash": truth_ns, "risk": truth_rk}}


def write_csv(recs) -> str:
    keys = sorted({k for r in recs for k in r})
    b = io.StringIO()
    w = csv.DictWriter(b, keys, lineterminator="\n")
    w.writeheader()
    w.writerows(recs)
    return b.getvalue()


def collect(name: str, recs, index: str) -> None:
    """Rows -> a CSV in the stub app -> `collect` into the index (stash format, as ES writes)."""
    p = Path(f"/tmp/{name}")
    p.write_text(write_csv(recs), encoding="utf-8")
    subprocess.run(["docker", "cp", str(p), f"{NAME}:/opt/splunk/etc/apps/{STUB}/lookups/{name}"], check=True)
    subprocess.run(["docker", "exec", "-u", "root", NAME, "chown", "splunk:splunk", f"/opt/splunk/etc/apps/{STUB}/lookups/{name}"], check=True)
    p.unlink()
    dt, rows, msgs, c = job(f"| inputlookup {name} | eval _time=tonumber(_time) | collect index={index} testmode=false")
    if rows is None or c.get("isFailed"):
        raise RuntimeError(f"collect {name}: {msgs}")


KV_ROWS = 200000 + 2750


def bulk(key: str, n: int, second: int) -> None:
    """n bulk bare rows 100.<second + i // 65536>.x.y through outputlookup (makeresults gives at most 50,000)."""
    k = (n + 49999) // 50000
    one(f'| makeresults count=50000 | eval p=mvrange(0, {k}) | mvexpand p | streamstats count AS i | where i <= {n} '
        f'| eval i=i - 1, ip="100.".({second} + floor(i / 65536)).".".(floor(i / 256) % 256).".".(i % 256), '
        f'threat_key="{key}", description="", weight=50, time={W0 - 86400}, _key="{key}|".ip '
        '| fields - _time i p | outputlookup append=true ip_intel')


def wait_count(index: str, n: int) -> None:
    for _ in range(60):
        if count_index(index) >= n:
            return
        time.sleep(3)
    raise RuntimeError(f"index {index}: {count_index(index)} events, expected {n}")


def count_index(index: str) -> int:
    rows = one(f"| eventcount summarize=false index={index} | stats sum(count) AS n")
    return int(float(rows[0].get("n") or 0)) if rows else 0


def kv_count() -> int:
    rows = one('| rest splunk_server=local /services/server/introspection/kvstore/collectionstats | mvexpand data '
               f'| spath input=data | search ns="{STUB}.ip_intel" | table count')
    return int(rows[0]["count"]) if rows else 0


def seed(a) -> int:
    work = Path(a.work)
    (work / "ctx").mkdir(parents=True, exist_ok=True)
    install_stub()
    ensure_roles()
    ips = window_ips(work)
    sd = plan_seed(ips)
    (work / "ctx" / "seed_truth.json").write_text(json.dumps(
        {k: sd[k] for k in ("hits", "ns_ips", "exact", "cidr_targets", "disabled", "truth")}, indent=1))
    if count_index("notable") == 0:
        print(f"[ctx_e2e] seeding {len(sd['notables'])} notables", flush=True)
        collect("wp_seed_notable.csv", sd["notables"], "notable")
        for line in sd["nonstash"]:
            st, _ = req("/services/receivers/simple?index=notable&sourcetype=wp_es_nonstash&source=wp_e2e",
                        body=line.encode(), ctype="text/plain")
            if st >= 300:
                raise RuntimeError(f"non-stash notable: HTTP {st}")
        st, j = req(f"/servicesNS/nobody/{STUB}/storage/collections/data/wp_es_review/batch_save",
                    body=json.dumps(sd["review"]).encode(), ctype="application/json")
        if st >= 300:
            raise RuntimeError(f"review state: HTTP {st} {str(j)[:200]}")
        wait_count("notable", len(sd["notables"]) + len(sd["nonstash"]))
    if count_index("risk") == 0:
        print(f"[ctx_e2e] seeding {len(sd['risk'])} risk events", flush=True)
        collect("wp_seed_risk.csv", sd["risk"], "risk")
        wait_count("risk", len(sd["risk"]))
    if count_index("threat_activity") == 0:
        collect("wp_seed_ta.csv", sd["ta"], "threat_activity")
        wait_count("threat_activity", len(sd["ta"]))
    if kv_count() != KV_ROWS + len(sd["ti"]):
        print("[ctx_e2e] ip_intel: 200,000 bulk rows and 2,750 bulk ranges, then the hits last", flush=True)
        req(f"/servicesNS/nobody/{STUB}/storage/collections/data/ip_intel", method="DELETE", timeout=1800)
        bulk("bulk_feed", 200000, 64)
        one('| makeresults count=2750 | streamstats count AS i | eval ip="100.".(80 + floor(i / 256)).".".(i % 256).".0/24", '
            'threat_key="bulk_ranges", description="", weight=50, _key="bulkr|".ip | fields - _time i | outputlookup append=true ip_intel')
        ti = sd["ti"]
        for i in range(0, len(ti), 500):
            st, j = req(f"/servicesNS/nobody/{STUB}/storage/collections/data/ip_intel/batch_save",
                        body=json.dumps(ti[i:i + 500]).encode(), ctype="application/json")
            if st >= 300:
                raise RuntimeError(f"ip_intel hits: HTTP {st} {str(j)[:200]}")
    else:
        print("[ctx_e2e] ip_intel already seeded", flush=True)
    time.sleep(5)
    print(f"[ctx_e2e] notable {count_index('notable')}, risk {count_index('risk')}, "
          f"threat_activity {count_index('threat_activity')}, ip_intel {kv_count()}", flush=True)
    return 0


# ---------------------------------------------------------------------------------- check

def nb_by_rule(rows):
    out = {}
    for r in rows or ():
        e = out.setdefault(r["wp_ip"], {}).setdefault(r["wp_rule"], {"n": 0, "prior": 0, "in": 0, "after": 0})
        e["n"] += int(r["n"])
        e["prior"] += int(r["n_prior"])
        e["in"] += int(r["n_in"])
        e["after"] += int(r["n_after"])
    return out


def nb_compare(got, want, ips):
    bad = []
    for ip in ips:
        g, w = got.get(ip, {}), want.get(ip, {})
        if g != w:
            bad.append(f"{ip}: got {g} want {w}")
    return bad


def risk_by_ip(rows):
    out = {}
    for r in rows or ():
        e = out.setdefault(r["wp_ip"], {"n": 0, "score": 0})
        e["n"] += int(r["n"])
        if r.get("fs") == "0" and r.get("score") not in (None, ""):
            e["score"] += float(r["score"])
    return {k: {"n": v["n"], "score": int(v["score"]) if float(v["score"]).is_integer() else v["score"]} for k, v in out.items()}


def ti_exact_ips(inp):
    return sorted({r["wp_ip"] for r in (inp.get("ti") or {}).get("exact") or ()})


def load_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def spl_semantics() -> list[str]:
    """14.3: mvappend / mvmap over runtime-null tagged fields, mvmap referencing another field,
    and max() over json_object text (string semantics)."""
    lines = []
    rows = one('| makeresults | eval a=null(), b=split("1.2.3.4;5.6.7.8", ";"), ip="5.6.7.8" '
               '| eval wp_v0=mvmap(a, "0|" . a), wp_v1=mvmap(b, "1|" . b) | eval wp_cx=mvappend(wp_v0, wp_v1) '
               '| eval m=mvmap(wp_cx, if(replace(wp_cx, "^\\d+\\|", "")==ip, replace(wp_cx, "\\|.*$", ""), null())) '
               '| eval z=mvappend(wp_v0, wp_v0) | eval zc=if(isnull(z), "null", "set") | table wp_v0 wp_cx m zc')
    r = rows[0] if rows else {}
    ok = r.get("wp_cx") == ["1|1.2.3.4", "1|5.6.7.8"] and r.get("m") == "1" and "wp_v0" not in r and r.get("zc") == "null"
    check("14.3 mvmap over a runtime-null field is null; mvappend skips it; mvmap reads another field (wp_ip)", ok, json.dumps(r))
    lines.append(f"* `mvappend`/`mvmap` null behaviour and the cross-field `mvmap`: {'as designed' if ok else 'DIFFERENT'} (`{json.dumps(r)}`).")
    rows = one('| makeresults count=4 | streamstats count AS i '
               '| eval t=case(i==1, 9, i==2, 10, i==3, 1797206400, i==4, 1797206399) '
               '| eval lab=json_object("k", substr("000000000000" . t, -12) . "|" . "e" . i, "t", "x") '
               '| stats max(lab) AS lab')
    lab = rows[0].get("lab") if rows else None
    ok = isinstance(lab, str) and json.loads(lab).get("k") == "001797206400|e3"
    check("14.3 max() over json_object text is a string max (the latest zero-padded time wins)", ok, lab)
    lines.append(f"* `max()` over `json_object` text: string semantics, latest zero-padded time wins: {'yes' if ok else 'NO'} (`{lab}`).")
    return lines


def chain_forms(scope_v4) -> list[str]:
    """14.3: the get_notable_index chain with both prefix forms: plan, optimizedSearch head,
    scanCount, against the unprefixed macro search; rows identical."""
    lines = ["", "| `get_notable_index` | plan | rows | scanCount | prefix scanCount vs `single` | optimizedSearch (head) |", "|---|---|---|---|---|---|"]
    chunk = sorted(scope_v4, key=ipkey)[:250]
    fields = C.DEFAULTS["notable_fields"]
    results = {}
    try:
        for gni in ("index=notable", "search index=notable"):
            set_macro("get_notable_index", gni)
            plan = S.macro_plan([NOTABLE_DEF, gni])
            q = S.notables_search(plan, fields, W0, W1, v4=chunk)
            single = S.notables_search("single", fields, W0, W1, v4=chunk)
            dt, rows, msgs, c = job(q, ns="/servicesNS/admin/webprint", earliest_time=W0 - 90 * 86400, latest_time="now")
            dt2, rows2, msgs2, c2 = job(single, ns="/servicesNS/admin/webprint", earliest_time=W0 - 90 * 86400, latest_time="now")
            key = lambda rs: sorted(json.dumps(x, sort_keys=True) for x in rs or ())
            same = key(rows) == key(rows2)
            opt = (c or {}).get("optimizedSearch") or ""
            results[gni] = (plan, len(rows or ()), int((c or {}).get("scanCount") or 0), int((c2 or {}).get("scanCount") or 0), same, opt)
            check(f"14.3 get_notable_index = '{gni}': plan {plan}, rows equal to the unprefixed macro search", rows is not None and same,
                  f"{len(rows or ())} rows, scanCount {results[gni][2]} vs {results[gni][3]}")
            check(f"14.3 get_notable_index = '{gni}': the prefix keeps TERM in the base search (scanCount below the macro scan)",
                  results[gni][2] < results[gni][3], f"{results[gni][2]} < {results[gni][3]}")
            head = opt[:110].replace("|", "\\|")
            lines.append(f"| `{gni}` | {plan} | {results[gni][1]} | {results[gni][2]} | {results[gni][3]} | `{head}…` |")
    finally:
        set_macro("get_notable_index", GNI_DEF)
    check("14.3 both prefix forms give the right plan", results.get("index=notable", ("",))[0] == "prefix_pipe"
          and results.get("search index=notable", ("",))[0] == "prefix_search")
    return lines


def cost_lines() -> list[str]:
    lines = []
    dt_r, rows_r, _, _ = job(S.ti_range_search(["disabled", "time"]))
    dt_n, rows_n, _, c = job(S.ti_noncanonical_search())
    nb = rows_n[0].get("n") if rows_n else None
    dt_full, _, _, _ = job("| inputlookup ip_intel | stats count")
    # [gate cost]: the probe reads the bare rows on the search head (its NOT wildcards are not
    # pushed down); it runs once per probe (10 min), so it may cost up to about a full read
    check("14.3 the noncanonical_bare probe costs at most about one full ip_intel read", dt_n <= max(2 * dt_full, 3.0), f"{dt_n:.2f} s vs {dt_full:.2f} s")
    lines.append(f"* Range pull: {len(rows_r or ())} rows in {dt_r:.2f} s. `noncanonical_bare` probe: n = {nb} in {dt_n:.2f} s "
                 f"(a full `inputlookup ip_intel | stats count`: {dt_full:.2f} s).")
    return lines


def kv_lines(exp_rows: int) -> list[str]:
    rows = one("| inputlookup ip_intel | stats count AS n")
    n_in = int(rows[0]["n"])
    n_kv = kv_count()
    lim = one("| rest splunk_server=local /services/configs/conf-limits/kvstore | table max_rows_per_query")
    mr = lim[0].get("max_rows_per_query") if lim else None
    check("14.3 C2: `inputlookup ip_intel | stats count` equals the KV store count (hits inserted last are read)",
          n_in == n_kv and n_kv >= exp_rows, f"inputlookup {n_in}, KV {n_kv}, max_rows_per_query {mr}")
    return [f"* ip_intel rows: `inputlookup | stats count` {n_in}, KV store collection count {n_kv}; "
            f"`limits.conf [kvstore] max_rows_per_query` = {mr}. The hits were inserted after the bulk rows."]


def big_prepass(ranges) -> list[str]:
    """14.3: the variant C pre-pass cost against the IR web search, at the P7 cap
    (CTX_TI_UNION_MAX bare rows: must stay within 60 %) and at >= 1M bare rows (P7 refuses C:
    too_large; its cost recorded)."""
    lines = []
    added = []
    cap = S.CTX_TI_UNION_MAX
    p7 = S.probe_requests("C")["P7"]["search"]
    b16, _, has6 = S.b16_buckets(ranges)
    q = S.ti_prepass_search("C", b16, has6, ["disabled", "time"])
    ns = "/servicesNS/admin/webprint"

    def measure():
        best_ir = best_c = None
        rows = None
        for _ in range(2):
            dt_ir, _, _, _ = job("search `webprint_ir_web` | stats count", ns=ns, earliest_time=FW[0], latest_time=FW[1])
            dt_c, rows, _, _ = job(q, ns=ns, earliest_time=FW[0], latest_time=FW[1])
            best_ir = dt_ir if best_ir is None else min(best_ir, dt_ir)
            best_c = dt_c if best_c is None else min(best_c, dt_c)
        return best_ir, best_c, S.prepass_split(rows or [], "C")

    try:
        base = int(one(p7)[0]["n"])
        fill = cap - base
        if fill > 0:
            print(f"[ctx_e2e] big: adding {fill:,} bulk bare rows (to the P7 cap {cap:,})", flush=True)
            bulk("bulk2_feed", fill, 96)
            added.append("bulk2_feed")
        n_cap = int(one(p7)[0]["n"])
        dt_ir, dt_c, sp = measure()
        pct = 100.0 * dt_c / dt_ir if dt_ir else 0.0
        check("14.3 variant C pre-pass at the P7 cap reads every bare row (read_rows = P7)",
              n_cap == cap and sp["read_rows"] is not None and int(sp["read_rows"]) == n_cap, f"P7 {n_cap}, read_rows {sp['read_rows']}")
        check(f"14.3 variant C pre-pass at the P7 cap ({cap:,} bare rows) within 60 % of the IR web search", pct <= 60.0,
              f"{dt_c:.2f} s vs {dt_ir:.2f} s ({pct:.0f} %)")
        lines.append(f"* Variant C pre-pass at the P7 cap ({n_cap:,} bare `ip_intel` rows): {dt_c:.2f} s against "
                     f"`webprint_ir_web | stats count` {dt_ir:.2f} s ({pct:.0f} %, gate 60 %); `read_rows` {sp['read_rows']} = P7.")
        more = 1_000_000 - n_cap + 1000
        print(f"[ctx_e2e] big: adding {more:,} more bulk bare rows (>= 1M)", flush=True)
        bulk("bulk3_feed", more, 112)
        added.append("bulk3_feed")
        n_big = int(one(p7)[0]["n"])
        total = None
        for _ in range(4):   # a full read of 1M KV rows right after the bulk insert can come back empty
            r = one('| inputlookup ip_intel where NOT ip="*/*" NOT ip="*-*" | stats count AS n')
            if r:
                total = int(r[0]["n"])
                break
            time.sleep(15)
        total = total if total is not None else -1
        check("14.3 --big: with >= 1M bare rows P7 counts past the cap, so variant C is refused (too_large)",
              total >= 1_000_000 and n_big == cap + 1, f"{total:,} bare rows, P7 {n_big:,}")
        dt_ir2, dt_c2, sp2 = measure()
        pct2 = 100.0 * dt_c2 / dt_ir2 if dt_ir2 else 0.0
        lines.append(f"* `--big`, {total:,} bare rows: P7 stops at {n_big:,} (> cap: variant C refused, ti `too_large`). "
                     f"Measured anyway: the C pre-pass {dt_c2:.2f} s against {dt_ir2:.2f} s ({pct2:.0f} %), `read_rows` {sp2['read_rows']}. "
                     f"That cost is why `CTX_TI_UNION_MAX` is {cap:,}, not the design's 2,000,000.")
    finally:
        for key in added:
            st, _ = req(f"/servicesNS/nobody/{STUB}/storage/collections/data/ip_intel?query=" +
                        urllib.parse.quote(json.dumps({"threat_key": key})), method="DELETE", timeout=1800)
            print(f"[ctx_e2e] big: removed {key} (HTTP {st})", flush=True)
    return lines


def ir_files(work: Path):
    def files(sub):
        return sorted(str(p) for p in (work / "ir" / sub).glob("*.wpir.csv*"))
    return files("baseline"), files("live")


def canonical_run(work: Path, inp, js_out: Path | None = None):
    """(python canonical, js canonical or None) of ir.run on the SPL IR with the context input."""
    cfg = json.loads((work / "synth" / "config.json").read_text())
    b, l = ir_files(work)
    py = ir.canonical(ir.run(cfg=cfg, baseline=b, live=l, context_input=inp)["report"])
    js = None
    if js_out is not None:
        p = js_out / "ctx_input.json"
        js_out.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(inp))
        subprocess.run(["node", str(ROOT / "splunk/ui/tools/parity_dump.mjs"), "--dir", str(work), "--out", str(js_out),
                        "--config", str(work / "synth" / "config.json"), "--baseline", ",".join(b), "--live", ",".join(l),
                        "--context-input", str(p)], check=True)
        js = (js_out / "report.json").read_text(encoding="utf-8")
    return py, js


def web031_ips(report) -> set[str]:
    """Addresses with a threat_intel_ip signal (WEB-031) on their ip anomaly."""
    return {a for a, sigs in C._signals_by_addr(report).items() if any(k == "threat_intel_ip" for _, k in sigs)}


def check_cmd(a) -> int:
    work = Path(a.work)
    cdir = work / "ctx"
    sd = load_json(cdir / "seed_truth.json")
    truth = sd["truth"]
    node = load_json(cdir / "node_runs.json")
    md = ["", "## Step 5c-5d: Splunk context (design ctx 13.3, gates 14.3)", "",
          "Enterprise Security is not installed: `splunk/docker/webprint_es_stub/` stands in for its objects "
          "(indexes `notable`, `risk`, `threat_activity`; the `ip_intel` KV lookup with `CIDR(ip)`; an ES-shaped "
          "`notable` macro that starts with `get_notable_index`). The seed is `ctx_e2e.py seed` (random seed 42). "
          "The `ContextFetcher` runs are `ctx_e2e.mjs` (Node, splunkd direct).", ""]
    # --- the Node runs (5c)
    main = node["runs"]["main"]
    inp = load_json(cdir / "ctx_input_node.json")
    scope = inp["scope_ips"]
    check("5c main: every source ok or partial (no error)", all((inp.get(k) or {}).get("status") in ("ok", "partial")
          for k in ("ti", "notables", "risk", "threat_activity")),
          ", ".join(f"{k} {(inp.get(k) or {}).get('status')}" for k in ("ti", "notables", "risk", "threat_activity")))
    check("5c main: plan prefix_pipe, TERM canary ok (stash notables)", inp["notables"].get("plan") == "prefix_pipe"
          and inp["notables"].get("term_check") == "ok", f"{inp['notables'].get('plan')} / {inp['notables'].get('term_check')}")
    check("5c main: ip_intel variant C (CIDR(ip)), status ok: read_rows equals P7 (no read_truncated)",
          inp["ti"].get("variant") == "C" and inp["ti"].get("status") == "ok" and inp["ti"].get("read_rows") == inp["ti"].get("kv_bare_rows"),
          f"{inp['ti'].get('variant')} {inp['ti'].get('status')} {inp['ti'].get('partial')} read_rows {inp['ti'].get('read_rows')} P7 {inp['ti'].get('kv_bare_rows')}")
    _, guard = C.guard(C.ti_parse(inp["ti"], C.settings_from_dict(inp["settings"])[0], inp["fetched_at"]), inp["ti"], C.settings_from_dict(inp["settings"])[0])
    check("5c main: the blast-radius guard drops the 30 /24 ranges together (dense /24s of the estate)",
          guard.get("total_dropped") is True, f"range effect {guard.get('range_effect')} of {guard.get('window_total')} window addresses")
    got_exact = ti_exact_ips(inp)
    want_exact = sorted(sd["exact"] + [sd["disabled"]], key=ipkey)     # the disabled row is read; the engine drops it
    check("5c main (C2): the pre-pass finds exactly the exact listings inserted last", got_exact == sorted(want_exact),
          f"{len(got_exact)} found, {len(want_exact)} expected")
    nb_scope = [ip for ip in scope if ":" not in ip and ip not in sd["ns_ips"]]
    bad = nb_compare(nb_by_rule(inp["notables"]["rows"]), truth["notables"], nb_scope)
    check("5c main: notables per (address, rule) and prior/in/after equal the seed (stash, every scope address)", not bad,
          f"{len(nb_scope)} addresses, {len(inp['notables']['rows'])} rows" if not bad else "; ".join(bad[:3]))
    rbad = [ip for ip in scope if risk_by_ip(inp["risk"]["rows"]).get(ip) != truth["risk"].get(ip)]
    check("5c main: risk events and object-side scores per address equal the seed", not rbad, "; ".join(rbad[:3]))
    owners = {r.get("owner") for r in inp["notables"]["rows"]}
    txt = json.dumps(inp)
    check("5c main: owners are unassigned/you/assigned only; no owner name in the input", owners <= {"unassigned", "you", "assigned"}
          and "wp_other_analyst" not in txt and '"admin"' not in txt, ", ".join(sorted(map(str, owners))))
    check("5c main: the event_id with HTML never reaches the input", "onerror" not in txt)
    st = node["runs"]
    check("5c exact definition: variant A2 finds the same exact listings", st["exact"]["variant"] == "A2" and st["exact"]["exact"] == got_exact,
          f"{st['exact']['variant']}, {len(st['exact']['exact'])} addresses")
    ns = st["noterm"]
    nsbad = nb_compare(nb_by_rule(ns["rows"]), {k: v for k, v in truth["nonstash"].items()}, sd["ns_ips"])
    check("14.3 C3: non-stash notables flip the canary to plan noterm (partial noterm) and are counted",
          ns["plan"] == "noterm" and ns["term_check"] == "failed" and "noterm" in ns["partial"] and not nsbad,
          f"{ns['plan']} / {ns['term_check']} / {ns['partial']}" + (f"; {nsbad[:2]}" if nsbad else ""))
    v6 = st["v6"]
    v6nb = nb_by_rule(v6["notables"]).get(V6, {})
    check("14.3 C4: IPv6 end to end (notables in three spellings, not ::151; risk; the v6 TI single from the range pull)",
          v6nb == truth["notables"].get(V6) and risk_by_ip(v6["risk"]).get(V6) == truth["risk"].get(V6) and v6["v6_ti_single"],
          f"notables {v6nb}, risk {risk_by_ip(v6['risk']).get(V6)}")
    ps = st["prefix_search"]
    check("5c get_notable_index = 'search index=notable': plan prefix_search, rows equal to prefix_pipe",
          ps["plan"] == "prefix_search" and ps["equal"], f"{ps['plan']}, equal {ps['equal']}")
    w = st["warn"]
    check("C17: a WARN message (peer-down stub) gives notables partial 'warnings'", w["status"] == "partial" and "warnings" in w["partial"], f"{w['status']} {w['partial']}")
    check("C17: a warning naming incident_review gives status_unknown", w["status_unknown_ir"] is True, str(w["status_unknown_ir"]))
    pl = st["plain"]
    check("P8: wp_plain (no imported roles) gets not_available with reasons, never 0",
          pl["ti"] == ["not_available", "no_lookup"] and pl["notables"] == ["not_available", "no_index"] and pl["risk"] == ["not_available", "no_index"],
          json.dumps(pl))
    tm = st["time"]
    check("C14: wp_time (srchTimeWin 30 d) gives partial lookback_clamped with the effective earliest",
          "lookback_clamped" in tm["partial"] and tm["effective_earliest"] is not None and int(tm["effective_earliest"]) > W0 - 90 * 86400 + 60,
          f"{tm['partial']} effective_earliest {tm['effective_earliest']}")
    md += ["| run (`ctx_e2e.mjs`) | result |", "|---|---|",
           f"| admin, report scope ({len(scope)} addresses), `CIDR(ip)` | ti {inp['ti']['status']} (variant {inp['ti']['variant']}, {len(got_exact)} exact, "
           f"{len(inp['ti'].get('ranges') or [])} ranges, read_rows {inp['ti'].get('read_rows')}), notables {inp['notables']['status']} "
           f"(plan {inp['notables']['plan']}, term check {inp['notables']['term_check']}, {inp['notables']['chunks']} chunks, "
           f"{len(inp['notables']['rows'])} rows), risk {inp['risk']['status']} ({len(inp['risk']['rows'])} rows), "
           f"threat_activity {inp['threat_activity']['status']}; {main['seconds']} s |",
           f"| exact definition (no `match_type`) | variant {st['exact']['variant']}, {len(st['exact']['exact'])} exact addresses |",
           f"| non-stash notables in the canary | plan {ns['plan']}, term check {ns['term_check']}, partial {', '.join(ns['partial'])} |",
           f"| IPv6 scope | notables {v6nb}, risk {risk_by_ip(v6['risk']).get(V6)} |",
           f"| `get_notable_index` = `search index=notable` | plan {ps['plan']}, rows equal {ps['equal']} |",
           f"| WARN stub / `incident_review` warning | {w['status']} {', '.join(w['partial'])} / status_unknown {w['status_unknown_ir']} |",
           f"| `wp_plain` | ti {pl['ti'][1]}, notables {pl['notables'][1]}, risk {pl['risk'][1]} (not available, never 0) |",
           f"| `wp_time` (srchTimeWin 30 d) | {', '.join(tm['partial'])}, effective earliest {tm['effective_earliest']} |", ""]
    # --- 14.3 gates over SPL directly
    md += ["### Gates 14.3", ""]
    md += kv_lines(KV_ROWS + 150)
    md += spl_semantics()
    md += cost_lines()
    md += chain_forms([ip for ip in scope if ":" not in ip])
    md += [""]
    if not a.no_big:
        md += big_prepass(inp["ti"].get("ranges") or [])
    # --- engine parity on the Node input
    py, js = canonical_run(work, inp, cdir / "js")
    check("13.2 e2e parity: Python ir.run(context_input) = JS runIr(contextInput), canonical bytes", py == js, f"{len(py)} bytes")
    rep = json.loads(py)
    base = json.loads((work / "report_spl_py.json").read_text())
    fed = set(C.threat_list(inp, [])[0])
    w31 = web031_ips(rep)
    check("13.2: WEB-031 fires on fed addresses only (static list empty)", w31 and all(any(ipaddress.ip_address(x) in ipaddress.ip_network(f, strict=False) for f in fed) for x in w31),
          f"{len(w31)} addresses with WEB-031, {len(fed)} fed entries")
    # UX29 / 15: notables, risk and threat_activity change only report.context and the rows' ctx
    # (report.assets included); only ip_intel feeds scoring
    ti_only = {k: v for k, v in inp.items() if k not in ("notables", "risk", "threat_activity")}
    py2, _ = canonical_run(work, ti_only)
    strip = lambda r: {k: ([{kk: vv for kk, vv in x.items() if kk != "ctx"} for x in v["rows"]] if k == "ips" else v)
                       for k, v in r.items() if k != "context"}
    rep2 = json.loads(py2)
    check("UX29/15: notables, risk and threat_activity change only report.context and rows' ctx (report.assets byte-equal)",
          json.dumps(strip(rep), sort_keys=True) == json.dumps(strip(rep2), sort_keys=True)
          and json.dumps(rep.get("assets"), sort_keys=True) == json.dumps(rep2.get("assets"), sort_keys=True))
    md += ["", f"Engine parity on the Node input: Python `ir.run(context_input=...)` and JS `runIr({{contextInput}})` "
           f"canonical reports {'byte-identical' if py == js else '**differ**'} ({len(py):,} bytes); WEB-031 on {len(w31)} fed addresses; "
           f"notables, risk and threat_activity change only `report.context` and the rows' `ctx` (`report.assets` unchanged).", ""]
    return finish(md, a.results)


def page_cmd(a) -> int:
    work = Path(a.work)
    cdir = work / "ctx"
    out = load_json(cdir / "page.json")
    md = ["", "## Step 6b: Splunk context in the page (`ctx_page_e2e.cjs`)", ""]
    if out.get("skipped"):
        md.append(f"Skipped: {out['skipped']}")
        return finish(md, a.results)
    inp = load_json(cdir / "ctx_input_page.json")
    page = (cdir / "report_page_ctx.json").read_text(encoding="utf-8")
    py, _ = canonical_run(work, inp)
    check("6b: the page's canonical report (context fetched live) = Python ir.run on the page's exported input", page == py,
          f"{len(page)} vs {len(py)} bytes")
    if page != py:
        (cdir / "report_page_ctx_py.json").write_text(py)
    for name, ok, detail in out.get("checks", []):
        check(f"6b: {name}", ok, detail)
    md += [f"The page ran Analyse with Splunk context on (feed mode), as admin; the post-pass arrived after the run. "
           f"Canonical report equal to Python on the page's own input: {'yes' if page == py else '**no**'}.", ""]
    md += [f"* {name}: {'PASS' if ok else 'FAIL'}{' - ' + detail if detail else ''}" for name, ok, detail in out.get("checks", [])]
    md += ["", "Screenshots: " + ", ".join(f"`{s}`" for s in out.get("screenshots", [])), ""]
    return finish(md, a.results)


def finish(md, results) -> int:
    ok = all(c[1] for c in checks)
    md.insert(2 if len(md) > 2 else len(md), f"Result: **{'PASS' if ok else 'FAIL'}** ({sum(c[1] for c in checks)}/{len(checks)} checks).")
    md.insert(3 if len(md) > 3 else len(md), "")
    if results:
        with open(results, "a", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")
    print(f"[ctx_e2e] {'PASS' if ok else 'FAIL'}", flush=True)
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("seed")
    p.add_argument("--work", required=True)
    p = sub.add_parser("check")
    p.add_argument("--work", required=True)
    p.add_argument("--results")
    p.add_argument("--no-big", action="store_true", help="skip the >= 1M row pre-pass measurement")
    p = sub.add_parser("page")
    p.add_argument("--work", required=True)
    p.add_argument("--results")
    a = ap.parse_args(argv)
    return {"seed": seed, "check": check_cmd, "page": page_cmd}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
