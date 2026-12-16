from __future__ import annotations

from typing import Any

from app.ui.render import esc, section_rows

COMPARE_FIELDS: tuple[tuple[str, str], ...] = (
    ("overview", "IP address"),
    ("overview", "Scope"),
    ("overview", "Reverse DNS"),
    ("overview", "AS name"),
    ("overview", "Registry"),
    ("overview", "Total prefixes"),
    ("overview", "Abuse email"),
    ("geo", "Country"),
    ("geo", "City"),
    ("geo", "Timezone"),
    ("network", "ASN"),
    ("network", "Organisation"),
    ("network", "ISP"),
    ("registration", "Registrar"),
    ("registration", "Created"),
    ("registration", "Expires"),
    ("registration", "DNSSEC"),
    ("hosting", "Resolved IPs"),
    ("hosting", "ASN"),
    ("hosting", "Country"),
    ("tls", "HTTP status"),
    ("tls", "TLS version"),
    ("tls", "Issuer"),
    ("hygiene", "SPF"),
    ("hygiene", "DMARC"),
    ("hygiene", "DKIM"),
)

LABEL_OVERRIDES = {
    "hosting": {
        "Resolved IPs": "Host IPs",
        "ASN": "Host ASN",
        "Country": "Host country",
        "City": "Host city",
    }
}


def _truncate(value: Any, limit: int = 60) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def compare_results(left: dict, right: dict) -> list[tuple[str, str, str, str]]:
    """Return (label, left, right, delta) rows for fields present in either result."""
    rows: list[tuple[str, str, str, str]] = []
    for key, label in COMPARE_FIELDS:
        a_value = section_rows(left, key).get(label)
        b_value = section_rows(right, key).get(label)
        if a_value is None and b_value is None:
            continue
        a_text = _truncate(a_value) if a_value is not None else "n/a"
        b_text = _truncate(b_value) if b_value is not None else "n/a"
        if a_text == b_text:
            delta = ""
        elif a_value is None:
            delta = "only B"
        elif b_value is None:
            delta = "only A"
        else:
            delta = "≠"
        rows.append((LABEL_OVERRIDES.get(key, {}).get(label, label), a_text, b_text, delta))
    return rows[:20]


def compare_header(left: dict, right: dict) -> str:
    return "\n".join(
        [
            "⚖️ <b>Perbandingan target</b>",
            f"A: <b>{esc(left.get('target'))}</b> · risk {left.get('risk', 0)}/100 ({left.get('verdict', 'n/a')})",
            f"B: <b>{esc(right.get('target'))}</b> · risk {right.get('risk', 0)}/100 ({right.get('verdict', 'n/a')})",
        ]
    )
