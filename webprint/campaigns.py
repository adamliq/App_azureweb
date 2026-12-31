"""Campaigns and the kill chain (DESIGN.md sections 13.7 and 13.9).

A campaign is one operation seen as many sessions: across entities (a /24 rotating, a botnet),
across days (a scanner that returns daily), across categories (Front Door, then APIM, then the
origin) and, with the optional extra sources, across the cloud control plane.

**Linking.** Each candidate session (a strong attack or abuse match, or an anomaly with a
severity >= 2 signal) gets a six-part signature (P pattern, M motif, U client, J TLS, T timing,
H target) and five *band keys* built from it (``P|M|U``, ``P|M|J``, ``P|M|T``, ``P|U|J|T``,
``P|H|U|T``), so a campaign survives the rotation of any one component. A key maps to the first
candidate that had it (one dict entry per key), and union-find joins the rest: linking is
O(candidates x keys), never pairwise. The pattern is in every key, so a scanner never links
with a stuffing run because they share a user agent.

**Persistence.** The pattern state keeps every campaign and an index key -> campaign id. All
counts are HyperLogLog unions (sessions, entities, networks, per pattern, per success kind,
per host), first/last seen are min/max and lists are bounded unions, so running ``detect``
twice on the same input leaves the state unchanged: updates are idempotent.

**Kill chain.** Qualifying extra-source episodes (``extras.py``) are joined to campaigns by IP
(strong), /24 (weak), device (``device_map``: strong; automatic name match: weak) and identity
(``site_identities`` of a host the campaign touched, or an identity an earlier joined episode
added: strong), within ``[first hostile request - killchain_lead, + killchain_window]``.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Iterable, Sequence

from . import cisa as _cisa
from .rollup import tooling_of_event, tooling_union
from .config import EXTRA_CATEGORIES, KILL_CHAIN, MARKS_ONLY_SOURCES, Config, subnet_of
from .sketch import HyperLogLog, hash32

HLL_P = 8
MAX_KEYS = 32
MAX_DAYS = 400
SAMPLES = 20
MAX_HOSTS = 10
LIVE_SAMPLE = 50
EVENTS_MAX = 50
UNLINKED_MAX = 20
SUCCESS_KINDS = ("sensitive_ok", "waf_through_ok", "login_ok", "s5xx_after_attack",
                 "large_response", "upload_ok", "shell_calls", "id_enum_ok", "mutation_through")
WEB_SUCCESS = frozenset({"sensitive_ok", "waf_through_ok", "upload_ok", "shell_calls",
                         "mutation_through"})
# Basis of a kill-chain stage seen only in the web sessions: reconnaissance, probing and
# credential attacks are attempts; the exploit stage is inferred from status codes (a 2xx, 5xx
# or WAF-through response is not proof of exploitation). Any stage seen in a joined backend
# episode is "corroborated".
WEB_BASIS = {"recon": "attempt", "probe": "attempt", "credential_attack": "attempt",
             "exploit": "inferred"}
# post-exploitation stages whose backend episode, joined at strong confidence, confirms an
# outcome (an mde_proc foothold, Key Vault credential access, an aad_audit privilege change,
# Graph reconnaissance)
POST_STAGES = ("foothold", "credential_access", "privilege", "cloud_recon")
STAGE_MITRE = {
    "recon": ("T1595.003 Active Scanning: Wordlist Scanning",),
    "probe": ("T1595.002 Active Scanning: Vulnerability Scanning",),
    "credential_attack": ("T1110 Brute Force",),
    "exploit": ("T1190 Exploit Public-Facing Application",),
    "foothold": ("T1505.003 Server Software Component: Web Shell",
                 "T1059 Command and Scripting Interpreter"),
    "credential_access": ("T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores",),
    "privilege": ("T1098.001 Account Manipulation: Additional Cloud Credentials",
                  "T1098.003 Account Manipulation: Additional Cloud Roles"),
    "cloud_recon": ("T1087.004 Account Discovery: Cloud Account",
                    "T1526 Cloud Service Discovery"),
}
IMDS_MITRE = "T1552.005 Unsecured Credentials: Cloud Instance Metadata API"
STAGE_RANK = {s: i for i, s in enumerate(KILL_CHAIN)}
_LATE = ("privilege", "credential_access", "cloud_recon")
_JOIN_ORDER = ["ip", "device", "identity", "/24"]


@dataclass
class Campaign:
    id: str
    status: str = "active"            # "active" (seen in this run) | "dormant" | "merged"
    merged_into: str = ""
    patterns: dict = field(default_factory=dict)   # pattern id -> sessions (HLL estimate)
    signature: dict = field(default_factory=dict)  # the components of its first member
    keys: list = field(default_factory=list)       # <= 32 linking keys
    first_seen: float = 0.0
    last_seen: float = 0.0
    days: list = field(default_factory=list)       # "YYYY-MM-DD", sorted, <= 400
    sessions: int = 0
    entities: int = 0
    networks: int = 0
    sample_entities: list = field(default_factory=list)
    sample_networks: list = field(default_factory=list)
    hosts: dict = field(default_factory=dict)
    categories: dict = field(default_factory=dict)
    ips: list = field(default_factory=list)
    success: dict = field(default_factory=dict)
    max_risk: int = 0
    kill_chain: dict | None = None
    live_sessions: list = field(default_factory=list)
    agentic: bool = False
    origins: list = field(default_factory=list)    # origin hosts / computers (device joins)
    identities: list = field(default_factory=list)  # identities added by joined episodes
    created_run: str = ""
    # CISA indicators of its member sessions and joined episodes (cisa.union_cisa; ids <= 32,
    # categories, strength; DESIGN.md 26.5). Indicator ids never link campaigns on their own.
    cisa: dict | None = None
    # AI tooling recorded by host telemetry in its joined episodes (rollup.tooling_of_event; at
    # most 8 by (ts, ids); DESIGN.md 13.14 F.5). Never from web or client-written evidence.
    tooling: list = field(default_factory=list)
    _samples: list = field(default_factory=list)   # [(start, entity)] behind sample_entities


def campaign_to_dict(c: Campaign) -> dict:
    d = asdict(c)
    d.pop("_samples", None)
    d["samples"] = [list(x) for x in c._samples]
    return d


def campaign_from_dict(d: dict) -> Campaign:
    known = set(Campaign.__dataclass_fields__) - {"_samples"}
    c = Campaign(**{k: v for k, v in d.items() if k in known})
    c._samples = [tuple(x) for x in d.get("samples", ())]
    return c


# ----------------------------------------------------------------------------- signatures

BANDS = (("P", "M", "U"), ("P", "M", "J"), ("P", "M", "T"), ("P", "U", "J", "T"),
         ("P", "H", "U", "T"))
# Adaptive-automation frameworks (ARTEX and its forks) are tools many operators run: the same
# framework aimed at another site is not the same operation, and linking the two would hand one
# actor the other's kill chain. Adaptive-automation signatures therefore link only on the same
# target as well.
AGENTIC_BANDS = (("P", "H", "M", "U"), ("P", "H", "M", "J"), ("P", "H", "M", "T"),
                 ("P", "H", "U", "J", "T"))


def band_keys(sig: dict) -> list[str]:
    """The linking keys of a signature; a key with a '-' (or empty) component is not formed."""
    out = []
    bands = AGENTIC_BANDS if sig.get("P") == "agentic_attack" else BANDS
    for parts in bands:
        vals = [str(sig.get(p, "-") or "-") for p in parts]
        if any(v == "-" for v in vals):
            continue
        out.append("|".join(f"{p}={v}" for p, v in zip(parts, vals)))
    return out


def link_groups(keys_of: Sequence[Sequence[str]]) -> list[list[int]]:
    """Union-find over candidates through shared keys (a key maps to the first candidate that
    had it). Groups are returned in order of their first member; members ascending."""
    parent = list(range(len(keys_of)))

    def find(a: int) -> int:
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    first: dict[str, int] = {}
    for i, ks in enumerate(keys_of):
        for k in ks:
            j = first.get(k)
            if j is None:
                first[k] = i
            else:
                ra, rb = find(i), find(j)
                if ra != rb:
                    if ra < rb:
                        parent[rb] = ra
                    else:
                        parent[ra] = rb
    groups: dict[int, list[int]] = {}
    for i in range(len(keys_of)):
        if keys_of[i]:
            groups.setdefault(find(i), []).append(i)
    return [groups[r] for r in sorted(groups)]


# -------------------------------------------------------------------------- HLL helpers

def _hll(ps, name: str) -> HyperLogLog:
    reg = ps.campaign_hll.get(name)
    return HyperLogLog(HLL_P, reg) if reg is not None else HyperLogLog(HLL_P)


def _hll_add(ps, name: str, value: str) -> None:
    """Add to the named HLL in place (registers are never shared between names; building a
    HyperLogLog copied the 4 KB registers on every add)."""
    reg = ps.campaign_hll.get(name)
    if type(reg) is not bytearray:
        reg = ps.campaign_hll[name] = bytearray(reg) if reg is not None else bytearray(1 << HLL_P)
    h = hash32(value, 17) & 0xFFFFFFFF
    i = h >> (32 - HLL_P)
    w = (h << HLL_P) & 0xFFFFFFFF
    rho = min((33 - w.bit_length()) if w else (33 - HLL_P), 33 - HLL_P)
    if rho > reg[i]:
        reg[i] = rho


def _est(ps, name: str) -> int:
    reg = ps.campaign_hll.get(name)
    if reg is None:
        return 0
    h = HyperLogLog(HLL_P, reg)
    return 0 if h.is_empty() else h.estimate()


def _hll_names(ps, cid: str) -> list[str]:
    pre = cid + "|"
    return [k for k in ps.campaign_hll if k.startswith(pre)]


def hll_index(ps) -> dict[str, set[str]]:
    """campaign id -> its HLL names, in one pass. _hll_names scans every HLL of every campaign
    (about 10 per campaign, up to campaign_max 50 000 campaigns), so calling it once per
    campaign or per member was quadratic; loops over many campaigns use this index instead.
    Campaign ids ("K0001") hold no "|", so the prefix is the campaign."""
    idx: dict[str, set[str]] = {}
    for n in ps.campaign_hll:
        idx.setdefault(n.split("|", 1)[0], set()).add(n)
    return idx


# -------------------------------------------------------------------------------- linking

def _resolve(ps, cid: str) -> str:
    seen = set()
    while cid in ps.campaigns and ps.campaigns[cid].merged_into and cid not in seen:
        seen.add(cid)
        cid = ps.campaigns[cid].merged_into
    return cid


def _next_id(ps) -> str:
    nums = [int(k[1:]) for k in ps.campaigns if k[1:].isdigit()]
    return f"K{max(nums, default=0) + 1:04d}"


def _merge(ps, into: Campaign, other: Campaign, idx: dict[str, set[str]] | None = None) -> None:
    names = sorted(idx.get(other.id, ())) if idx is not None else _hll_names(ps, other.id)
    for name in names:
        suffix = name[len(other.id):]
        h = _hll(ps, into.id + suffix)
        h.merge(_hll(ps, name))
        ps.campaign_hll[into.id + suffix] = h.reg
        if idx is not None:
            idx.setdefault(into.id, set()).add(into.id + suffix)
    for k in other.keys:
        if k not in into.keys and len(into.keys) < MAX_KEYS:
            into.keys.append(k)
        ps.campaign_keys[k] = into.id
    into.first_seen = min(into.first_seen, other.first_seen)
    into.last_seen = max(into.last_seen, other.last_seen)
    into.days = sorted(set(into.days) | set(other.days))[-MAX_DAYS:]
    into._samples = sorted(set(into._samples) | set(other._samples))[:SAMPLES]
    for ip in other.ips:
        if ip not in into.ips:
            into.ips.append(ip)
    into.max_risk = max(into.max_risk, other.max_risk)
    into.agentic = into.agentic or other.agentic
    for x in other.origins:
        if x not in into.origins and len(into.origins) < 16:
            into.origins.append(x)
    for x in other.identities:
        if x not in into.identities and len(into.identities) < 32:
            into.identities.append(x)
    if other.cisa:
        into.cisa = _cisa.union_cisa([into.cisa, other.cisa])
    if other.tooling:
        into.tooling = tooling_union(into.tooling, other.tooling)
    other.status, other.merged_into = "merged", into.id


def _qualifies(members: Sequence[dict], cfg: Config) -> bool:
    keys = {m["ckey"] for m in members}
    days = {m["day"] for m in members}
    high = any(m.get("attack") and m["attack"][2] == "high" and m["sig"]["P"] == m["attack"][0]
               for m in members)
    # an adaptive automated attack (13.8) is one actor's operation however few sources it used, so it is a
    # campaign of its own and a kill chain can attach to it
    agentic = any(m.get("agentic") for m in members)
    return len(keys) >= cfg.campaign_min_keys or len(days) >= 2 or high or agentic


def link(cands: Sequence[dict], ps, cfg: Config, run_tag: str = "") -> tuple[dict, set, set]:
    """Link candidates (sorted by (start, entity)) into the campaigns of the pattern state.
    Returns ({candidate index: campaign id}, touched campaign ids, new campaign ids)."""
    keys_of = [band_keys(c["sig"]) for c in cands]
    groups = link_groups(keys_of)
    member_of: dict[int, str] = {}
    touched, new = set(), set()
    idx = hll_index(ps) if groups else {}
    next_no = None                  # the next campaign number, found once per call
    for g in groups:
        # distinct keys in first-seen order (a list membership test was quadratic in a big group)
        gkeys = list(dict.fromkeys(k for i in g for k in keys_of[i]))
        existing = sorted({_resolve(ps, ps.campaign_keys[k]) for k in gkeys if k in ps.campaign_keys},
                          key=lambda x: (int(x[1:]) if x[1:].isdigit() else 0, x))
        members = [cands[i] for i in g]
        if existing:
            camp = ps.campaigns[existing[0]]
            for other in existing[1:]:
                _merge(ps, camp, ps.campaigns[other], idx)
                touched.add(other)
        else:
            if not _qualifies(members, cfg):
                continue
            if next_no is None:
                next_no = int(_next_id(ps)[1:])
            cid = f"K{next_no:04d}"
            next_no += 1
            camp = Campaign(id=cid, signature=dict(members[0]["sig"]), created_run=run_tag,
                            first_seen=members[0]["start"], last_seen=members[0]["end"])
            ps.campaigns[cid] = camp
            new.add(cid)
        _absorb(ps, camp, members, gkeys, cfg, idx)
        touched.add(camp.id)
        for i in g:
            member_of[i] = camp.id
    for cid in touched:
        c = ps.campaigns[cid]
        if c.status != "merged":
            c.status = "active"
    return member_of, touched, new


def _absorb(ps, camp: Campaign, members: Sequence[dict], gkeys: Sequence[str], cfg: Config,
            idx: dict[str, set[str]] | None = None) -> None:
    """`idx`: hll_index(ps), kept up to date here with every HLL name this call adds."""
    cid = camp.id
    if idx is None:
        idx = hll_index(ps)
    names = idx.setdefault(cid, set())
    # the hosts with an HLL so far; grows below exactly as the names do
    tracked = {n[len(cid) + 3:] for n in names if n.startswith(cid + "|h:")}

    def add(name: str, value: str) -> None:
        names.add(name)
        _hll_add(ps, name, value)

    for k in gkeys:
        if k not in camp.keys and len(camp.keys) < MAX_KEYS:
            camp.keys.append(k)
        if k in camp.keys:
            ps.campaign_keys[k] = cid
    days = set(camp.days)
    samples = set(camp._samples)
    for m in members:
        add(cid + "|s", m["sid"])
        add(cid + "|e", m["entity"])
        add(cid + "|n", m["ckey"])
        if m["sig"]["P"] and m["sig"]["P"] != "-":
            add(f"{cid}|p:{m['sig']['P']}", m["sid"])
        for s in m.get("success", ()):
            add(f"{cid}|x:{s}", m["sid"])
        for h in m.get("hosts", ())[:3]:
            if h in tracked or len(tracked) < MAX_HOSTS:
                tracked.add(h)
                add(f"{cid}|h:{h}", m["sid"])
        for cat in m.get("categories", {}):
            add(f"{cid}|c:{cat}", m["sid"])
        days.add(m["day"])
        samples.add((m["start"], m["entity"]))
        camp.first_seen = min(camp.first_seen, m["start"]) if camp.first_seen else m["start"]
        camp.last_seen = max(camp.last_seen, m["end"])
        for ip in m.get("ips", ()):
            if ip not in camp.ips and len(camp.ips) < cfg.campaign_ips:
                camp.ips.append(ip)
        for o in m.get("origins", ()):
            if o not in camp.origins and len(camp.origins) < 16:
                camp.origins.append(o)
        camp.max_risk = max(camp.max_risk, int(m.get("risk", 0)))
        if m.get("cisa"):
            camp.cisa = _cisa.union_cisa([camp.cisa, m["cisa"]])
        if (m["sig"]["P"] == "agentic_attack" or m.get("agentic")
                or (m.get("attack") and m["attack"][0] == "agentic_attack")):
            camp.agentic = True
    camp.days = sorted(days)[-MAX_DAYS:]
    camp._samples = sorted(samples)[:SAMPLES]


def refresh(ps, camp: Campaign, idx: dict[str, set[str]] | None = None) -> None:
    """Recompute the estimate fields of a campaign from its HLLs. Callers refreshing many
    campaigns pass hll_index(ps) (current for this campaign)."""
    cid = camp.id
    camp.sessions = _est(ps, cid + "|s")
    camp.entities = _est(ps, cid + "|e")
    camp.networks = _est(ps, cid + "|n")
    names = sorted(idx.get(cid, ()) if idx is not None else _hll_names(ps, cid))
    camp.patterns = {n[len(cid) + 3:]: _est(ps, n) for n in names if n.startswith(cid + "|p:")}
    camp.success = {n[len(cid) + 3:]: _est(ps, n) for n in names if n.startswith(cid + "|x:")}
    hosts = {n[len(cid) + 3:]: _est(ps, n) for n in names if n.startswith(cid + "|h:")}
    camp.hosts = dict(sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_HOSTS])
    camp.categories = {n[len(cid) + 3:]: _est(ps, n) for n in names if n.startswith(cid + "|c:")}
    camp.sample_entities = [e for _s, e in camp._samples]
    nets = []
    for _s, e in camp._samples:
        n = _net_of(e)
        if n not in nets:
            nets.append(n)
    camp.sample_networks = nets[:SAMPLES]


def _net_of(entity: str) -> str:
    if entity.startswith("ip:"):
        return subnet_of(entity[3:].split("|", 1)[0])
    if entity.startswith("net:"):
        return entity[4:]
    return entity


def evict(ps, now: float, cfg: Config) -> int:
    """Campaigns not seen for campaign_ttl_days are dropped; above campaign_max, the oldest
    last_seen first (ties: id). Their keys and HLLs go with them."""
    drop = [c.id for c in ps.campaigns.values() if now - c.last_seen > cfg.campaign_ttl_days * 86400]
    dset = set(drop)       # (was rebuilt for every campaign: quadratic)
    alive = sorted((c for c in ps.campaigns.values() if c.id not in dset),
                   key=lambda c: (c.last_seen, c.id))
    over = len(alive) - cfg.campaign_max
    if over > 0:
        drop += [c.id for c in alive[:over]]
    dset = set(drop)
    for cid in drop:
        ps.campaigns.pop(cid, None)
    if dset:
        # one pass over the HLL names, not one per dropped campaign
        for n in [n for n in ps.campaign_hll if n.split("|", 1)[0] in dset]:
            del ps.campaign_hll[n]
    for k in [k for k, v in ps.campaign_keys.items() if v in dset]:
        del ps.campaign_keys[k]
    return len(drop)


# ------------------------------------------------------------------------------ kill chain

def _ids(s: str) -> list[str]:
    return [x for x in (s or "").split(",") if x]


def _what(d: dict) -> str:
    s = d["source"]
    dur = max(0.0, (d["last"] or 0) - (d["first"] or 0))
    span = f"{dur / 60:.0f} min" if dur >= 60 else f"{dur:.0f} s"
    if s == "mde_proc":
        return (f"{d['parent']} \u2192 {', '.join(d['examples'][:3])} ({', '.join(d['verbs']) or 'new child'})"
                f" x{d['n']} in {span} on {d['device']}")
    if s == "kv":
        actor = d["actors"][0] if d["actors"] else "?"
        return (f"{d['n']} Key Vault reads of {d['targets']} objects on {d['device']} by {actor}"
                f" from {', '.join(d['ips'][:2]) or '?'} in {span}")
    if s == "aad_audit":
        op = next(iter(d["ops"]), "directory change")
        actor = d["actors"][0] if d["actors"] else "?"
        return f"{op} by {actor} on {', '.join(d['examples'][:2])}"
    if s == "aad_signin":
        return (f"{d['fail']} failed Entra sign-ins from {', '.join(d['ips'][:1])} in {span}"
                + (f", then {d['success_after_burst']} succeeded" if d["success_after_burst"] else ""))
    if s == "graph":
        actor = d["actors"][0] if d["actors"] else "?"
        return f"{d['route_peak']} Graph resources read in {span} by {actor} ({d['targets']} operations)"
    return s


def _ep_idents(d: dict) -> set[str]:
    out = set()
    for a in d.get("actors", ()):
        out.update(_ids(a))
    if d["source"] == "aad_audit":
        for t in d.get("examples", ()):
            out.update(_ids(t))
    return out


def join_episodes(camps: Sequence[Campaign], t0: dict[str, float], eps: Sequence[dict],
                  cfg: Config) -> tuple[dict[str, list[dict]], list[dict]]:
    """Join qualifying episodes (sorted by (first, key)) to campaigns. `t0` maps campaign id ->
    its first hostile web request. Returns ({campaign id: events}, unlinked episodes)."""
    by_ip: dict[str, list[int]] = {}
    by_net: dict[str, list[int]] = {}
    hosts_of: list[set] = []
    idents: list[set] = []
    for i, c in enumerate(camps):
        for ip in c.ips:
            by_ip.setdefault(ip, []).append(i)
            by_net.setdefault(subnet_of(ip), []).append(i)
        hs = set(c.hosts) | set(c.origins)
        hosts_of.append(hs)
        ids = set(c.identities)
        for site, vals in (cfg.site_identities or {}).items():
            if site.lower() in hs or any(site.lower() == h.split(".", 1)[0] for h in hs):
                for v in vals:
                    ids.update(_ids(str(v).lower()))
        idents.append(ids)
    dmap = {k.lower().split(".", 1)[0]: v.lower() for k, v in (cfg.device_map or {}).items()}
    out: dict[str, list[dict]] = {}
    unlinked = []
    lead, win = cfg.killchain_lead, cfg.killchain_window
    for d in eps:
        joins: dict[int, tuple[int, str, str]] = {}   # campaign -> (rank, join, confidence)
        kinds: dict[int, set] = {}                     # campaign -> every join that matched

        def offer(i: int, rank: int, how: str, conf: str) -> None:
            kinds.setdefault(i, set()).add(how)
            if i not in joins or rank < joins[i][0]:
                joins[i] = (rank, how, conf)
        for ip in d.get("ips", ()):
            for i in by_ip.get(ip, ()):
                offer(i, 0, "ip", "strong")
        if d["source"] == "mde_proc" and d.get("device"):
            dev = d["device"]
            mapped = dmap.get(dev)
            for i, hs in enumerate(hosts_of):
                if mapped and (mapped in hs or any(mapped == h.split(".", 1)[0] for h in hs)):
                    offer(i, 1, "device", "strong")
                elif any(dev == h or dev == h.split(".", 1)[0] for h in hs):
                    offer(i, 3, "device", "weak")
        eids = _ep_idents(d)
        if eids:
            for i, ids in enumerate(idents):
                if ids & eids:
                    offer(i, 2, "identity", "strong")
        for ip in d.get("ips", ()):
            for i in by_net.get(subnet_of(ip), ()):
                offer(i, 4, "/24", "weak")
        hit = False
        for i in sorted(joins):
            c = camps[i]
            t = t0.get(c.id, c.first_seen)
            if not (t - lead <= d["first"] <= t + win):
                continue
            hit = True
            _rank, how, conf = joins[i]
            out.setdefault(c.id, []).append({
                "ts": d["first"], "stage": d["stage"], "source": d["source"], "join": how,
                "joins": sorted(kinds[i], key=_JOIN_ORDER.index), "confidence": conf, "what": _what(d), "n": d["n"], "verbs": d.get("verbs", []),
                "last": d["last"], "device": d.get("device", "") or ""})
            if d.get("cisa"):
                c.cisa = _cisa.union_cisa([c.cisa, d["cisa"]])
                tl = tooling_of_event(out[c.id][-1], d["cisa"])
                if tl is not None:
                    c.tooling = tooling_union(c.tooling, [tl])
            if d["source"] == "aad_audit":           # transitive identity joins
                new = sorted(_ep_idents(d) - idents[i])
                idents[i].update(new)
                for x in new:
                    if x not in c.identities and len(c.identities) < 32:
                        c.identities.append(x)
        if not hit:
            unlinked.append(d)
    unlinked.sort(key=lambda d: (STAGE_RANK.get(d["stage"], 99), d["first"], d["key"]))
    return out, unlinked[:UNLINKED_MAX]


def kill_chain(web: dict[str, float], events: Sequence[dict], success: dict, cfg: Config,
               missing_sources: Sequence[str]) -> dict:
    """The kill chain of one campaign: web stages from its member sessions, the rest from joined
    episodes (section 13.9)."""
    stages = dict(web)
    for e in events:
        s = e["stage"]
        if s not in stages or e["ts"] < stages[s]:
            stages[s] = e["ts"]
    stages = {s: stages[s] for s in KILL_CHAIN if s in stages}
    if not stages:
        return {}
    t0 = min(stages.values())
    last = max(stages.values())
    elapsed = last - t0
    slack = cfg.killchain_slack

    def le(a: str, b: str) -> bool:
        return a not in stages or b not in stages or stages[a] <= stages[b] + slack
    order_ok = (le("recon", "probe") and le("probe", "exploit") and le("exploit", "foothold")
                and all(le(x, y) for x in ("recon", "probe", "exploit", "foothold") for y in _LATE)
                and le("recon", "credential_attack"))
    web_success = any(success.get(k) for k in WEB_SUCCESS)
    full = (len(stages) >= cfg.killchain_min_stages and elapsed <= cfg.killchain_window
            and ("probe" in stages or "exploit" in stages)
            and ("foothold" in stages or ("exploit" in stages and web_success))
            and ("privilege" in stages or "credential_access" in stages))
    # stage basis (DESIGN.md 13.9): a stage seen in a joined backend episode is corroborated;
    # a web exploit stage is inferred from status codes; other web stages are attempts
    ev_stages = {e["stage"] for e in events}
    basis = {s: ("corroborated" if s in ev_stages else WEB_BASIS.get(s, "corroborated"))
             for s in stages}
    observed = bool(full) and basis.get("foothold") == "corroborated"
    evs = sorted(events, key=lambda e: (e["ts"], e["source"]))
    conf = next((e for e in evs if e["stage"] in POST_STAGES and e.get("confidence") == "strong"),
                None)
    firsts, seen = [], set()
    for e in evs:
        if e["stage"] not in seen:
            seen.add(e["stage"])
            firsts.append(e)
    rest = [e for e in evs if e not in firsts]
    shown = sorted(firsts + rest[:max(0, EVENTS_MAX - len(firsts))], key=lambda e: (e["ts"], e["source"]))
    mitre = []
    for s in stages:
        for m in STAGE_MITRE.get(s, ()):
            if m not in mitre:
                mitre.append(m)
    if any("imds" in e.get("verbs", ()) for e in events):
        mitre.append(IMDS_MITRE)
    return {"stages": stages,
            "time_to_stage": {s: round(t - t0) for s, t in stages.items()},
            "elapsed_s": round(elapsed), "within_window": elapsed <= cfg.killchain_window,
            "full_chain": bool(full), "machine_speed": bool(elapsed < cfg.killchain_window),
            "full_chain_observed": observed, "full_chain_inferred": bool(full) and not observed,
            "stage_basis": basis,
            "confirmed_by": ({k: conf[k] for k in ("ts", "stage", "source", "join", "what") if k in conf}
                             if conf is not None else None),
            "order_ok": bool(order_ok),
            "events": [{k: e[k] for k in ("ts", "stage", "source", "join", "joins", "confidence",
                                          "what") if k in e}
                       for e in shown],
            "missing_stages": [s for s in KILL_CHAIN if s not in stages],
            "missing_sources": list(missing_sources), "mitre": mitre}


def missing_sources(counts: dict) -> list[str]:
    """Extra sources with no records at all in the run (the kill-chain sources: the
    marks-only sources of design 0.1.7 7.4 feed no stage, so they are never "missing")."""
    return [s for s in EXTRA_CATEGORIES if s not in MARKS_ONLY_SOURCES and not counts.get(s)]


def report_dict(ps, c: Campaign, new: set | None, anomalies: dict[str, list[str]],
                idx: dict[str, set[str]] | None = None) -> dict:
    refresh(ps, c, idx)
    d = campaign_to_dict(c)
    for k in ("samples", "origins", "identities", "created_run", "keys"):
        d.pop(k, None)
    d["new"] = None if new is None else c.id in new     # None: not compared (no baseline)
    d["anomalies"] = sorted(anomalies.get(c.id, ()))[:LIVE_SAMPLE]
    d["machine_speed"] = bool(c.agentic and c.kill_chain and c.kill_chain.get("machine_speed"))
    return d


def summary_for_anomaly(c: Campaign, new: set | None) -> dict:
    return {"id": c.id, "days": len(c.days), "entities": c.entities, "networks": c.networks,
            "new": None if new is None else c.id in new, "agentic": c.agentic,
            "full_chain": bool(c.kill_chain and c.kill_chain.get("full_chain")),
            "full_chain_observed": bool(c.kill_chain and c.kill_chain.get("full_chain_observed")),
            "full_chain_inferred": bool(c.kill_chain and c.kill_chain.get("full_chain_inferred"))}


def day_count(c: Campaign) -> int:
    return len(c.days)


def is_flaggable(c: Campaign, cfg: Config) -> bool:
    """CAMPAIGN flag: 2+ days or campaign_min_keys networks, and an attack pattern."""
    from .patterns import LIBRARY
    attack = {d.id for d in LIBRARY if d.family == "attack"}
    has_attack = any(p in attack for p in c.patterns) or c.signature.get("P", "") in attack
    return has_attack and (len(c.days) >= 2 or c.networks >= cfg.campaign_min_keys)


def candidates_sorted(cands: Iterable[dict], cfg: Config) -> tuple[list[dict], int]:
    """At most campaign_max_sessions candidates, by (-score, start, entity); returned in
    (start, entity) order with the number cut."""
    cl = list(cands)
    trunc = 0
    if len(cl) > cfg.campaign_max_sessions:
        cl.sort(key=lambda c: (-(c["attack"][1] if c.get("attack") else 0.0), c["start"], c["entity"]))
        trunc = len(cl) - cfg.campaign_max_sessions
        cl = cl[:cfg.campaign_max_sessions]
    cl.sort(key=lambda c: (c["start"], c["entity"]))
    return cl, trunc


def log2(x: float) -> float:
    return math.log2(x) if x > 0 else 0.0
