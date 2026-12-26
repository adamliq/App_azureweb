"""Routes: URL splitting, templating, query keys, classification (sensitive, secret, login,
static, payload, ASP.NET), the gates, redaction helpers, and the hot-path benchmarks."""
from __future__ import annotations

import os
import random
import time

import pytest

from webprint import route
from webprint.config import Config, ua_family
from webprint.route import (FLAG_BIT, api_route, classify, normalise_path, query_keys,
                            redact_query, redact_url, split_url, strip_port, template)

# the Log4Shell JNDI prefix, joined at runtime so this file is not an antivirus trigger
# (splunk/APPINSPECT.md "AV / Defender hygiene")
JNDI = "".join(["$", "{jndi:"])


def names(bits: int) -> set[str]:
    return {n for n, b in FLAG_BIT.items() if bits & b}


def test_strip_port_and_split_url():
    assert strip_port("Shop.Contoso.com:443") == "shop.contoso.com"
    assert strip_port("[2001:db8::1]:8443") == "2001:db8::1"
    assert strip_port("N/A") == ""
    assert split_url("https://u:p@Shop.Contoso.com:443/a/b?x=1&y=2#frag") == (
        "shop.contoso.com", "/a/b", "x=1&y=2")
    assert split_url("/path?q") == ("", "/path", "q")
    assert split_url("N/A") == ("", "", "")
    assert split_url("https://h.example") == ("h.example", "", "")


def test_normalise_path():
    assert normalise_path("") == ("/", False)
    assert normalise_path("//a//b/") == ("/a/b/", False)
    assert normalise_path("/a%20b") == ("/a b", False)
    assert normalise_path("/%252e%252e/etc") == ("/%2e%2e/etc", True)     # survives one decode
    assert normalise_path("x/y") == ("/x/y", False)


@pytest.mark.parametrize("path,route_,ids", [
    ("/orders/1234/items", "/orders/{id}/items", ("1234",)),
    ("/users/u1234", "/users/{id}", ("u1234",)),
    ("/api/v1/users", "/api/v1/users", ()),                      # API versions are not ids
    ("/d/3F2504E0-4F89-11D3-9A0C-0305E82C3301", "/d/{guid}",
     ("3F2504E0-4F89-11D3-9A0C-0305E82C3301",)),
    ("/u/jane.doe@contoso.com", "/u/{email}", ()),
    ("/r/2026-12-14", "/r/{date}", ()), ("/r/20261214", "/r/{date}", ()),
    ("/t/deadbeefdeadbeef00", "/t/{hex}", ("deadbeefdeadbeef00",)),
    ("/s/aGVsbG8gd29ybGQxMjM0NTY3", "/s/{b64}", ()),
    ("/Files/Report-2026.PDF", "/files/report-2026.pdf", ()),     # file names untouched
    ("/img/1234.png", "/img/1234.png", ()),
])
def test_template_rules(path, route_, ids):
    assert template(path) == (route_, ids)


def test_template_caps():
    r, ids = template("/" + "/".join(str(i) for i in range(20)))
    assert r.endswith("/…") and r.count("/") == route.MAX_SEGMENTS + 1
    assert len(ids) == route.MAX_IDS
    assert len(template("/" + "z" * 500)[0]) == route.MAX_ROUTE_LEN


def test_query_keys():
    assert query_keys("b=2&A=1&a=3&&c") == ("a", "b", "c")
    assert query_keys("-") == () and query_keys("") == ()
    assert query_keys("%5F_VIEWSTATE=x") == ("__viewstate",)
    many = "&".join(f"k{i:02d}=v" for i in range(40))
    assert len(query_keys(many)) == route.MAX_QUERY_KEYS
    assert query_keys("x" * 50 + "=1") == ("x" * 32,)


def test_api_route():
    assert api_route("Orders", "Get-Order") == "api:orders/get-order"
    assert api_route("orders", "") == "api:orders" and api_route("", "x") == ""


@pytest.mark.parametrize("method,path,query,flags,family", [
    ("GET", "/.env", "", {"secret"}, "env"),
    ("GET", "/.git/config", "", {"secret"}, "git"),
    ("GET", "/wp-login.php", "", {"login", "script"}, "wordpress"),
    ("GET", "/actuator/health", "", set(), "actuator"),
    ("GET", "/.well-known/security.txt", "", set(), ""),
    ("GET", "/backup.sql", "", {"secret"}, "backup"),
    ("GET", "/web.config", "", {"secret"}, "config"),
    ("GET", "/app/main.js", "", {"static"}, ""),
    ("POST", "/account/login", "", {"login", "write"}, ""),
    ("POST", "/oauth2/token", "", {"login", "write"}, ""),
    ("GET", "/cmd.aspx", "c=whoami", {"script", "secret", "payload:cmd"}, "shell"),
    ("GET", "/search", "q=%27%20or%201%3D1", {"payload:sqli"}, ""),
    ("GET", "/x", "q=<script>alert(1)</script>", {"payload:xss"}, ""),
    ("GET", "/x", "q=" + JNDI + "ldap://e}", {"payload:jndi"}, ""),
    ("GET", "/fetch", "url=http://169.254.169.254/metadata", {"payload:ssrf"}, ""),
    ("GET", "/../../etc/passwd", "", {"payload:traversal"}, ""),
    ("GET", "/%2e%2e/win.ini", "", {"payload:traversal"}, ""),
    ("GET", "/%252e%252e/win.ini", "", {"payload:traversal", "double_encoded"}, ""),
    ("GET", "/PROGRA~1/", "", {"aspnet:tilde"}, ""),
    ("GET", "/WebResource.axd", "d=1", {"aspnet:axd"}, ""),
    ("GET", "/elmah.axd", "", {"aspnet:axd", "aspnet:diag", "secret"}, "aspnet_diag"),
    ("GET", "/svc/Orders.asmx", "WSDL", {"script", "aspnet:wsdl"}, ""),
    ("GET", "/svc/Orders.asmx", "op=x", {"script"}, ""),
    ("GET", "/svc/Orders.svc/js", "", {"aspnet:wsdl"}, ""),
    ("GET", "/bin/Contoso.dll", "", {"aspnet:bin", "secret"}, "aspnet_internal"),
    ("GET", "/App_Data/db.mdf", "", {"aspnet:bin", "secret"}, "aspnet_internal"),
    ("POST", "/default.aspx", "__VIEWSTATE=x&__EVENTVALIDATION=y",
     {"write", "script", "aspnet:viewstate"}, ""),
])
def test_classify(method, path, query, flags, family):
    bits, fam = classify(method, normalise_path(path)[0] if "%" in path else path, query)
    assert names(bits) == flags and fam == family


def test_custom_routes_and_login_operation():
    cfg = Config(sensitive_routes=[r"/internal/"], login_routes=[r"/sso/start$"])
    assert classify("GET", "/internal/x", "", cfg)[1] == "custom"
    assert "login" in names(classify("GET", "/sso/start", "", cfg)[0])
    assert "login" in names(classify("POST", "/x", "", operation="Get-Token")[0])


def _fuzz_paths(n: int, seed: int = 11) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    words = ["", "api", "v1", "orders", "1234", ".env", ".git", "wp-admin", "wp-login.php",
             "admin", "console", "actuator", "cgi-bin", "server-status", "swagger", "bin",
             "App_Data", "app_code", "aspnet_client", "trace.axd", "WebResource.axd", "a.asmx",
             "s.svc", "js", "PROGRA~1", "~1", "x.bak", "db.sql", "index.php", "login", "token",
             "..", "%2e%2e", "etc", "passwd", "img.png", "style.css", "default.aspx",
             ".well-known", "security.txt", "phpmyadmin", "pma", "manager", "html", "union",
             "select", "a;id", "%252e", "web.config", "info.php", "shell.jsp"]
    qs = ["", "x=1", "wsdl", "__VIEWSTATE=a", "q=' or 1=1--", "cmd=id", "u=169.254.169.254",
          "a=<script>", "p=" + JNDI + "x}", "x=%27union%20select", "__foo=1"]
    out = []
    for _ in range(n):
        segs = [rng.choice(words) for _ in range(rng.randint(1, 6))]
        out.append(("/" + "/".join(segs), rng.choice(qs)))
    return out


def test_gates_change_nothing():
    """Combined alternations behind cheap gates == every regex run unconditionally."""
    cfgs = [None, Config(sensitive_routes=[r"/secret-area/"])]
    for cfg in cfgs:
        for path, q in _fuzz_paths(5000):
            p = normalise_path(path)[0]
            for m in ("GET", "POST"):
                assert classify(m, p, q, cfg) == classify(m, p, q, cfg, gate=False), (p, q)


def test_combined_alternation_equals_per_family():
    import re
    from webprint.config import SENSITIVE_EXCLUDE, SENSITIVE_ROUTES
    excl = re.compile("|".join(SENSITIVE_EXCLUDE))
    for path, _ in _fuzz_paths(3000, seed=5):
        lp = normalise_path(path)[0].lower()
        best = None
        for fam, pat in SENSITIVE_ROUTES.items():
            m = re.search(pat, lp)
            if m and (best is None or m.start() < best[0]):
                best = (m.start(), fam)
        expect = best[1] if best and not excl.search(lp) else ""
        assert classify("GET", normalise_path(path)[0], "")[1] == expect, lp


def test_redaction_helpers():
    assert redact_query("id=123&q=%27%20or%201=1&flag") == "id=&q=%27%20or%20&flag"
    assert redact_url("https://u:pw@h.example:443/a/jane@contoso.com?k=v#f") == \
        "https://h.example:443/a/{email}?k="
    assert redact_url("https://example.com/dashboard?x=1", host_only=True) == "https://example.com/"
    assert route.redact_raw_path("/a/jane%40contoso.com/b") == "/a/{email}/b"


# ------------------------------------------------------------------------------- benchmarks

@pytest.mark.skipif(os.environ.get("WEBPRINT_BENCH") != "1", reason="set WEBPRINT_BENCH=1")
def test_bench_route_hot_functions():
    paths = [f"/api/orders/{i}/items/{i * 7}" for i in range(50_000)]
    t0 = time.perf_counter()
    for p in paths:
        template(p)
    t1 = time.perf_counter()
    for p in paths:
        classify("GET", p, "page=2&sort=asc")
    t2 = time.perf_counter()
    uas = [f"Mozilla/5.0 (Windows NT 10.0) Chrome/{i % 300}.0 Safari/537.36" for i in range(50_000)]
    for ua in uas:
        ua_family(ua)
    t3 = time.perf_counter()
    n = len(paths)
    print(f"\ntemplate (cold ids): {n / (t1 - t0):,.0f}/s; classify: {n / (t2 - t1):,.0f}/s; "
          f"ua_family (300 distinct): {n / (t3 - t2):,.0f}/s")
