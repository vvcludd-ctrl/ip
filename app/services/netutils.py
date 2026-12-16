from __future__ import annotations

import ipaddress
import re
import time
from datetime import datetime, timezone
from typing import Optional

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?"
    r"(?:\.(?!-)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,63}$"
)
ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


def clean_target(raw: str) -> str:
    value = raw.strip()
    value = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", value)
    value = value.split("/")[0]
    value = value.split("?")[0]
    value = value.split("#")[0]
    value = value.split("@")[-1]
    if value.startswith("["):
        value = value[1:].split("]", 1)[0]
    elif value.count(":") == 1:
        value = value.split(":")[0]
    value = value.strip(" .")
    asn = re.fullmatch(r"as\s*(\d{1,10})", value, flags=re.IGNORECASE)
    if asn:
        return f"AS{asn.group(1)}"
    return value.lower()


def parse_ip(value: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def parse_asn(value: str) -> Optional[int]:
    m = ASN_RE.match(value.strip())
    return int(m.group(1)) if m else None


def is_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value))


def target_kind(value: str) -> str:
    if parse_ip(value):
        return "ip"
    if parse_asn(value) and not parse_ip(value):
        return "asn"
    if is_domain(value):
        return "domain"
    return "unknown"


RIR_LABELS = {
    "arin": "ARIN",
    "ripe": "RIPE NCC",
    "apnic": "APNIC",
    "lacnic": "LACNIC",
    "afrinic": "AFRINIC",
    "iana": "IANA",
}


def rir_label(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    text = str(value).strip().lower()
    for key, label in RIR_LABELS.items():
        if key in text:
            return label
    parts = [p for p in text.split(".") if p]
    if len(parts) >= 3:
        return parts[-2].upper()
    return text.upper()


def nearest_hosts(value: str, limit: int = 24) -> tuple[Optional[str], list[str]]:
    """Return the closest hosts around an address inside its /24 (IPv4) or /64 (IPv6)."""
    addr = parse_ip(value)
    if not addr:
        return None, []
    prefix = 24 if addr.version == 4 else 64
    net = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
    first = int(net.network_address)
    last = int(net.broadcast_address)
    target = int(addr)
    offsets = [0]
    for delta in range(1, limit * 2):
        offsets.extend((delta, -delta))
    hosts: list[str] = []
    for offset in offsets:
        candidate = target + offset
        if first < candidate < last:
            hosts.append(str(ipaddress.ip_address(candidate)))
        if len(hosts) >= limit:
            break
    return str(net), hosts


SPECIAL_NETS = (
    (ipaddress.ip_network("100.64.0.0/10"), "shared (CGNAT)"),
    (ipaddress.ip_network("192.0.2.0/24"), "documentation"),
    (ipaddress.ip_network("198.51.100.0/24"), "documentation"),
    (ipaddress.ip_network("203.0.113.0/24"), "documentation"),
    (ipaddress.ip_network("2001:db8::/32"), "documentation"),
    (ipaddress.ip_network("198.18.0.0/15"), "benchmark"),
)


def ip_scope(ip: ipaddress._BaseAddress) -> str:
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if getattr(ip, "is_global", False):
        return "global"
    for net, label in SPECIAL_NETS:
        if ip.version == net.version and ip in net:
            return label
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    return "special"


def parse_date(value) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d",
        "%d-%b-%Y",
        "%Y.%m.%d",
        "%d.%m.%Y",
        "%Y%m%d",
    ):
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def fmt_date(value) -> str:
    parsed = parse_date(value)
    return parsed.strftime("%Y-%m-%d") if parsed else (str(value).strip() if value else "n/a")


def days_until(value) -> Optional[int]:
    parsed = parse_date(value)
    if not parsed:
        return None
    return (parsed - datetime.now(timezone.utc)).days


def age_days(value) -> Optional[int]:
    parsed = parse_date(value)
    if not parsed:
        return None
    return (datetime.now(timezone.utc) - parsed).days


def human_age(days: Optional[int]) -> str:
    if days is None:
        return "n/a"
    if days < 0:
        return f"in {_human_span(-days)}"
    return _human_span(days)


def _human_span(days: int) -> str:
    if days < 31:
        return f"{days}d"
    if days < 365:
        return f"{days // 30}mo {days % 30}d"
    return f"{days // 365}y {(days % 365) // 30}mo"


def truncate(text: str, limit: int = 64) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def chunk_text(text: str, size: int = 3500) -> list[str]:
    if len(text) <= size:
        return [text]
    chunks: list[str] = []
    current = ""
    for line in text.splitlines(keepends=True):
        if len(current) + len(line) > size and current:
            chunks.append(current)
            current = ""
        if len(line) > size:
            for i in range(0, len(line), size):
                chunks.append(line[i : i + size])
            continue
        current += line
    if current:
        chunks.append(current)
    return chunks or [text]


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def elapsed_ms(start: float) -> int:
    return int((time.monotonic() - start) * 1000)
