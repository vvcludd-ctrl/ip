from __future__ import annotations

import asyncio

from app.core.state import RateLimiter, SessionStore, limiter, sessions, stats
from app.services import dns
from app.services.netutils import (
    clean_target,
    nearest_hosts,
    parse_asn,
    parse_ip,
    rir_label,
    target_kind,
)


def check_parsing() -> None:
    cases = {
        "8.8.8.8": "ip",
        "https://github.com/user/repo": "domain",
        "  Google.COM ": "domain",
        "AS15169": "asn",
        "as13335": "asn",
        "2001:4860:4860::8888": "ip",
        "[2001:4860:4860::8888]:443": "ip",
        "not a target": "unknown",
        "user@example.com": "domain",
        "example.com:443": "domain",
        "http://example.com/path?q=1#frag": "domain",
        "AS 15169": "asn",
        "  [2001:4860:4860::8888]  ": "ip",
        "HTTP://Example.COM:8080/path": "domain",
    }
    for raw, expected in cases.items():
        target = clean_target(raw)
        got = target_kind(target)
        assert got == expected, f"{raw!r} -> {target!r} {got} != {expected}"
    assert clean_target("AS 15169") == "AS15169"
    assert clean_target("as15169") == "AS15169"
    assert parse_asn("AS15169") == 15169
    assert parse_asn("15169") == 15169
    assert parse_asn("AS-1") is None
    assert parse_ip("8.8.8.8") is not None
    assert rir_label("whois.arin.net") == "ARIN"
    assert rir_label("ripe") == "RIPE NCC"
    print(f"parsing ok ({len(cases)} cases, helpers ok)")


def check_hygiene() -> None:
    spf = dns.parse_spf(["v=spf1 include:_spf.google.com ip4:1.2.3.4 ~all"])
    assert spf["present"] and spf["policy"] == "~all" and spf["lookups"] == 1, spf
    assert dns.parse_spf(["v=spf1 +all"])["policy"] == "+all"
    assert dns.parse_spf([])["present"] is False
    assert dns.parse_spf(["v=spf1 include:a include:b include:c include:d include:e include:f include:g include:h include:i include:j include:k -all"])["too_many_lookups"]
    dmarc = dns.parse_dmarc(["v=DMARC1; p=quarantine; sp=reject; pct=100"])
    assert dmarc["policy"] == "quarantine" and dmarc["subdomain_policy"] == "reject", dmarc
    assert dns.parse_dmarc([])["policy"] == "none"
    dkim = dns.parse_dkim({"s1": "v=DKIM1; k=rsa; p=abc", "s2": "v=DKIM1; k=rsa; p="})
    assert dkim["present"] and dkim["selectors"] == ["s1"] and dkim["empty"] == ["s2"], dkim
    empty = dns.parse_dkim({"default": "v=DKIM1; p="})
    assert not empty["present"] and empty["empty_only"], empty
    assert not dns.parse_dkim({})["present"]
    print("hygiene parsers ok")


def check_dnsbl() -> None:
    listed, codes, error = dns.classify_dnsbl_answers(["127.0.0.2"])
    assert listed and codes and error is None
    listed, codes, error = dns.classify_dnsbl_answers(["127.0.0.2", "127.0.0.4"])
    assert listed and len(codes) == 2
    listed, codes, error = dns.classify_dnsbl_answers(["127.255.255.254"])
    assert not listed and error and not codes, (listed, codes, error)
    listed, codes, error = dns.classify_dnsbl_answers(["127.0.0.10", "127.255.255.254"])
    assert listed and error is None and "PBL" in codes[0]
    listed, codes, error = dns.classify_dnsbl_answers(["127.0.0.1", "127.255.255.254"])
    assert not listed and error and not codes, (listed, codes, error)
    listed, codes, error = dns.classify_dnsbl_answers(["127.255.255.254", "127.0.0.1"])
    assert not listed and error, (listed, codes, error)
    listed, codes, error = dns.classify_dnsbl_answers(["192.0.2.5"])
    assert not listed and not codes and error, (listed, codes, error)
    listed, codes, error = dns.classify_dnsbl_answers(["10.0.0.1"])
    assert not listed and not codes and error, (listed, codes, error)
    listed, codes, error = dns.classify_dnsbl_answers([])
    assert not listed and error is None
    print("dnsbl classification ok")


def check_rdap() -> None:
    from app.services import rdap

    for data in (None, [], "boom", 42, {"errorCode": 404}):
        out = rdap.normalize_ip_rdap(data)
        assert "error" in out, (data, out)
        assert "error" in rdap.normalize_domain_rdap(data), data
        assert "error" in rdap.normalize_asn_rdap(data), data

    weird = {
        "handle": "NET-1",
        "status": "not-a-list",
        "entities": ["oops", {"roles": "abuse", "vcardArray": "bad"}, {"vcardArray": [None]}],
        "events": [None, {"eventAction": "registration", "eventDate": "2024-01-01T00:00:00Z"}],
        "remarks": [None, {"description": "hello"}, {"description": ["a", "b"]}],
        "cidr0_cidrs": ["x", {"v4prefix": "1.2.3.0", "length": 24}, {"length": 64}],
        "nameservers": [None, {"ldhName": "ns1.example.com"}, {}],
        "secureDNS": "nope",
    }
    out = rdap.normalize_ip_rdap(weird)
    assert out["status"] == [] and out["cidrs"] == ["1.2.3.0/24"], out
    assert out["events"] == {"registration": "2024-01-01T00:00:00Z"}
    assert "hello" in out["remarks"] and "a b" in out["remarks"]
    dom = rdap.normalize_domain_rdap(weird)
    assert dom["nameservers"] == ["ns1.example.com"] and dom["secure_dns"] is None, dom
    assert rdap.normalize_asn_rdap(weird)["handle"] == "NET-1"
    print("rdap normalization ok")


def check_threat_scoring() -> None:
    from app.services.scanner import _ip_threat, _verdict

    rows, risk = _ip_threat({}, [], None, {})
    assert risk == 0 and _verdict(risk) == "clean"
    assert any(label == "Verdict" and "clean" in value for label, value in rows), rows
    dnsbl = [{"name": "Spamhaus ZEN", "listed": True, "codes": ["SBL listed"]}]
    _, risk = _ip_threat({}, dnsbl, True, {"vulns": ["CVE-1", "CVE-2"]})
    assert risk == 45 + 30 + 5 + 10, risk
    many = [{"name": f"BL{i}", "listed": True, "codes": ["x"]} for i in range(20)]
    _, risk = _ip_threat({}, many, True, {"vulns": [f"CVE-{i}" for i in range(20)]})
    assert risk == 90, risk
    capped = [{"name": "Spamhaus ZEN", "listed": True, "codes": ["x"]}, *many]
    _, risk = _ip_threat({"hosting": True, "proxy": True}, capped, True, {"vulns": ["CVE-1"]})
    assert risk == 100, risk
    _, risk = _ip_threat({"hosting": True, "proxy": True}, [], False, {})
    assert risk == 15, risk
    assert _verdict(0) == "clean" and _verdict(1) == "low"
    assert _verdict(30) == "medium" and _verdict(60) == "high"
    print("threat scoring ok (capped at 100)")


def check_netutils() -> None:
    net, hosts = nearest_hosts("8.8.8.8", limit=10)
    assert net == "8.8.8.0/24" and len(hosts) == 10 and hosts[0] == "8.8.8.8", (net, hosts)
    assert "8.8.8.9" in hosts and "8.8.8.7" in hosts and "8.8.8.255" not in hosts, hosts
    edge_net, edge_hosts = nearest_hosts("8.8.8.1", limit=4)
    assert edge_net == "8.8.8.0/24" and edge_hosts[0] == "8.8.8.1", edge_hosts
    assert all(h != "8.8.8.0" for h in edge_hosts), edge_hosts
    edge_net6, edge_hosts6 = nearest_hosts("2001:4860:4860::8888", limit=5)
    assert edge_net6 == "2001:4860:4860::/64" and edge_hosts6[0] == "2001:4860:4860::8888", (edge_net6, edge_hosts6)
    assert all(":" in h for h in edge_hosts6)
    assert nearest_hosts("not-an-ip") == (None, [])
    print("nearest hosts ok")


def check_helpers() -> None:
    from datetime import datetime, timezone

    from app.services.netutils import human_age, ip_scope, parse_date

    assert ip_scope(parse_ip("8.8.8.8")) == "global"
    assert ip_scope(parse_ip("10.0.0.1")) == "private"
    assert ip_scope(parse_ip("127.0.0.1")) == "loopback"
    assert ip_scope(parse_ip("169.254.1.1")) == "link-local"
    assert ip_scope(parse_ip("224.0.0.1")) == "multicast"
    assert ip_scope(parse_ip("0.0.0.0")) == "unspecified"
    assert ip_scope(parse_ip("100.64.0.1")) == "shared (CGNAT)"
    assert ip_scope(parse_ip("192.0.2.1")) == "documentation"
    assert ip_scope(parse_ip("198.18.0.1")) == "benchmark"
    assert ip_scope(parse_ip("2001:db8::1")) == "documentation"
    assert ip_scope(parse_ip("2001:4860:4860::8888")) == "global"
    assert ip_scope(parse_ip("::1")) == "loopback"
    assert ip_scope(parse_ip("fe80::1")) == "link-local"
    assert ip_scope(parse_ip("ff02::1")) == "multicast"

    for value in ("2024-05-01T10:00:00", "2024-05-01T10:00:00Z", "2024-05-01 10:00:00", "2024-05-01", "01-May-2024"):
        parsed = parse_date(value)
        assert parsed is not None and parsed.tzinfo is not None, (value, parsed)
    assert parse_date("2024-05-01T10:00:00+07:00").utcoffset().total_seconds() == 7 * 3600
    assert parse_date(None) is None and parse_date("") is None and parse_date("not a date") is None
    assert parse_date(datetime(2024, 5, 1)).tzinfo is not None
    assert parse_date(1714557600).tzinfo == timezone.utc
    assert human_age(-5) == "in 5d" and human_age(0) == "0d" and human_age(None) == "n/a"
    assert human_age(45) == "1mo 15d" and human_age(400) == "1y 1mo"
    print("scope, date & age helpers ok")


def check_state() -> None:
    store = SessionStore()
    session = store.get(7)
    token = session.put_result("8.8.8.8", {"target": "8.8.8.8", "sections": []})
    token2 = session.put_result("1.1.1.1", {"target": "1.1.1.1", "sections": []})
    assert session.put_result("8.8.8.8", {"target": "8.8.8.8"}) == token
    recent = session.recent_results(exclude=token2)
    assert recent[0][0] == token, recent
    session.drop_result(token2)
    assert session.get_result(token2) is None
    assert session.get_target(token2) == "1.1.1.1"

    lim = RateLimiter(limit=2, window=60)
    assert lim.allow(1)[0] and lim.allow(1)[0]
    allowed, retry = lim.allow(1)
    assert not allowed and retry >= 1
    assert lim.retry_after(1) >= 1

    before = stats.snapshot()["scans"]
    stats.hit(42, "ip")
    snap = stats.snapshot()
    assert snap["scans"] == before + 1 and snap["kinds"]["ip"] >= 1 and snap["users"] >= 1
    assert isinstance(limiter, RateLimiter) and isinstance(sessions, SessionStore)
    print("session store & rate limiter ok")


async def check_live() -> None:
    from app.services import scanner
    from app.services.http import HttpService
    from app.services.netutils import chunk_text
    from app.ui.render import render_full, render_summary

    http = HttpService()
    try:
        for func, arg in (
            (scanner.scan_ip, "8.8.8.8"),
            (scanner.scan_ip, "10.0.0.1"),
            (scanner.scan_domain, "example.com"),
            (scanner.scan_asn, 13335),
        ):
            result = await func(http, arg)
            assert result["sections"], f"no sections for {arg}"
            assert render_summary(result)
            chunks = render_full(result)
            assert all(len(c) <= 3800 for c in chunks)
            print(
                f"live ok: {result['kind']:<6} {result['target']:<16} "
                f"sections={len(result['sections'])} chunks={len(chunks)} ms={result['elapsed_ms']}"
            )
        full = await scanner.scan_ip(http, "8.8.8.8")
        keys = {s["key"] for s in full["sections"]}
        assert {"overview", "geo", "network", "threat", "exposure"} <= keys, keys
        exposure = next(s for s in full["sections"] if s["key"] == "exposure")
        assert any(label == "Open ports" for label, _ in exposure["rows"]), exposure
        threat = next(s for s in full["sections"] if s["key"] == "threat")
        assert any(label == "DNSBL blocked" for label, _ in threat["rows"]), threat
        bl = next(s for s in full["sections"] if s["key"] == "blacklists")
        assert any("n/a" in value or "listed" in value or value == "clean" for _, value in bl["rows"])
        assert isinstance(chunk_text("x" * 9000, 3500), list)
    finally:
        await http.close()


if __name__ == "__main__":
    check_parsing()
    check_hygiene()
    check_dnsbl()
    check_netutils()
    check_helpers()
    check_rdap()
    check_threat_scoring()
    check_state()
    import sys

    if "--offline" not in sys.argv:
        asyncio.run(check_live())
