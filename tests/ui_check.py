from __future__ import annotations

import asyncio
import sys

from app.core.state import SessionStore
from app.services import scanner
from app.services.http import HttpService
from app.ui import keyboards
from app.ui.render import render_compare, render_full, render_section_detail, render_summary


def walk(markup, out: list[bytes]) -> None:
    if markup is None:
        return
    for row in markup.inline_keyboard:
        for button in row:
            if button.callback_data:
                out.append(button.callback_data.encode())


def assert_limits(label: str, markup) -> int:
    data: list[bytes] = []
    walk(markup, data)
    bad = [d for d in data if len(d) > 64]
    assert not bad, f"{label}: {len(bad)} oversized callback(s): {bad[:3]}"
    return len(data)


def ui_offline() -> None:
    store = SessionStore()
    user = 42
    session = store.get(user)
    buttons = 0
    buttons += assert_limits("main", keyboards.main_menu(True))
    buttons += assert_limits("back", keyboards.back_menu())
    buttons += assert_limits("cancel", keyboards.cancel_menu())
    buttons += assert_limits("samples", keyboards.samples_menu(session))
    buttons += assert_limits(
        "prefix",
        keyboards.prefix_menu(
            session.put_target("8.8.8.0/24"),
            [f"8.8.8.{i}" for i in range(1, 25)],
            session,
        ),
    )
    buttons += assert_limits("history", keyboards.history_menu([("t1", "8.8.8.8"), ("t2", "2001:4860:4860::8888")]))
    buttons += assert_limits("compare", keyboards.compare_choice_menu("t1", [("t2", "google.com"), ("t3", "AS13335")]))
    domain_token = session.put_result("example.com", {"kind": "domain", "target": "example.com"})
    buttons += assert_limits(
        "result-domain",
        keyboards.result_menu(
            {
                "kind": "domain",
                "target": "example.com",
                "asn": 13335,
                "sections": [
                    {"key": "hosting", "title": "Resolved Host", "icon": "🛰", "rows": [("Resolved IPs", "93.184.216.34, 2606:2800:220:1:248:1893:25c8:1946")]},
                ],
            },
            domain_token,
            session=session,
        ),
    )
    ipv6_token = session.put_result("2001:4860:4860::8888", {"kind": "ip", "target": "2001:4860:4860::8888"})
    buttons += assert_limits(
        "result-ipv6",
        keyboards.result_menu(
            {
                "kind": "ip",
                "target": "2001:4860:4860::8888",
                "asn": 15169,
                "sections": [
                    {"key": "overview", "title": "Overview", "icon": "🌐", "rows": [("IP address", "2001:4860:4860::8888")]},
                    {"key": "routing", "title": "Routing", "icon": "🧭", "rows": [("Sample prefixes", "2400:cb00:a312::/48, 2400:cb00:425::/48")]},
                    {"key": "exposure", "title": "Exposed Services (Shodan)", "icon": "🔎", "rows": [("Open ports", "53, 443")]},
                ],
            },
            ipv6_token,
            session=session,
        ),
    )
    buttons += assert_limits(
        "prefix-ipv6",
        keyboards.prefix_menu(
            session.put_result("2001:4860:4860::8888", {"kind": "ip", "target": "2001:4860:4860::8888"}),
            ["2001:4860:4860::8888", "2001:4860:4860::8889"],
            session,
        ),
    )
    print(f"ui offline ok ({buttons} callbacks <= 64 bytes)")


def fake_results() -> list[dict]:
    rows = [(f"Field {i}", "x" * 40) for i in range(40)]
    sections = [
        {"key": k, "title": t, "icon": i, "rows": rows[: n], "notes": []}
        for k, t, i, n in (
            ("overview", "Overview", "🌐", 8),
            ("geo", "Geolocation", "📍", 9),
            ("network", "Network & ASN", "🛰", 7),
            ("rdap", "RDAP Registry", "📋", 12),
            ("threat", "Threat Intelligence", "🛡", 8),
            ("abuse", "Abuse & Contacts", "🚨", 6),
        )
    ]
    return [
        {
            "kind": "ip",
            "target": "2001:4860:4860::8888",
            "title": "dns.google",
            "asn": 15169,
            "sections": sections,
            "warnings": ["Registration expires in 12 days."],
            "sources": ["ipwho.is", "RDAP", "DNSBL"],
            "risk": 35,
            "verdict": "medium",
            "elapsed_ms": 1200,
        },
        {
            "kind": "domain",
            "target": "a-very-long-subdomain-name.example.co.id",
            "title": "example.co.id",
            "asn": None,
            "sections": sections,
            "warnings": [],
            "sources": ["RDAP"],
            "risk": 0,
            "verdict": "clean",
            "elapsed_ms": 900,
        },
    ]


def ui_results() -> None:
    store = SessionStore()
    session = store.get(7)
    results = fake_results()
    for result in results:
        token = session.put_result(result["target"], result)
        assert len(token.encode()) <= 8
        assert_limits("result-menu", keyboards.result_menu(result, token, session=session))
        assert_limits("result-expanded", keyboards.result_menu(result, token, expanded=True, session=session))
        assert_limits(
            "result-compare",
            keyboards.result_menu(
                result, token, recent=session.recent_results(exclude=token), session=session
            ),
        )
        summary = render_summary(result)
        assert len(summary) <= 3800, len(summary)
        assert "Sumber:" in summary
        chunks = render_full(result)
        assert all(len(c) <= 3800 for c in chunks), [len(c) for c in chunks]
        for section in result["sections"]:
            detail = render_section_detail(result, section["key"])
            assert len(detail) <= 3800, (section["key"], len(detail))
        assert session.get_result(token) is result
        assert session.get_target(token) == result["target"]
        assert "Bagian tidak ditemukan" in render_section_detail(result, "missing")
    from app.core.compare import compare_header, compare_results

    left = {
        "target": "8.8.8.8",
        "risk": 10,
        "verdict": "low",
        "sections": [
            {
                "key": "overview",
                "title": "Overview",
                "icon": "🌐",
                "rows": [("IP address", "8.8.8.8"), ("AS name", "GOOGLE")],
                "notes": [],
            },
            {
                "key": "geo",
                "title": "Geolocation",
                "icon": "📍",
                "rows": [("Country", "United States"), ("City", "San Jose")],
                "notes": [],
            },
        ],
    }
    right = {
        "target": "1.1.1.1",
        "risk": 25,
        "verdict": "low",
        "sections": [
            {
                "key": "overview",
                "title": "Overview",
                "icon": "🌐",
                "rows": [("IP address", "1.1.1.1"), ("AS name", "CLOUDFLARENET")],
                "notes": [],
            },
            {
                "key": "geo",
                "title": "Geolocation",
                "icon": "📍",
                "rows": [("Country", "Australia")],
                "notes": [],
            },
        ],
    }
    rows = compare_results(left, right)
    assert len(rows) == 4, rows
    assert any(label == "City" and a == "San Jose" and b == "n/a" for label, a, b, _ in rows), rows
    assert any(label == "IP address" and delta == "≠" for label, _, _, delta in rows), rows
    text = compare_header(left, right) + "\n\n" + render_compare(rows)
    assert len(text) <= 3800 and "Perbandingan" in text
    same = compare_results(left, left)
    assert all(delta == "" for *_, delta in same), same
    assert "tidak ada perbedaan" in render_compare([]).lower()
    print("ui results ok (menus, summaries, chunks, compare within limits)")


async def ui_live() -> None:
    http = HttpService()
    store = SessionStore()
    session = store.get(9)
    try:
        result = await scanner.scan_ip(http, "8.8.8.8")
        token = session.put_result(result["target"], result)
        assert_limits("live-result", keyboards.result_menu(result, token))
        assert_limits("live-expanded", keyboards.result_menu(result, token, expanded=True))
        summary = render_summary(result)
        assert "8.8.8.8" in summary
        assert len(summary) <= 3800
        full = render_full(result)
        assert all(len(c) <= 3800 for c in full)
        detail = render_section_detail(result, "threat")
        assert "Threat Intelligence" in detail
        print(f"ui live ok (sections={len(result['sections'])}, chunks={len(full)}, ms={result['elapsed_ms']})")
    finally:
        await http.close()


if __name__ == "__main__":
    ui_offline()
    ui_results()
    if "--offline" not in sys.argv:
        asyncio.run(ui_live())
