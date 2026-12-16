from __future__ import annotations

import asyncio
import ipaddress
import secrets
from typing import Any, Optional

import dns.asyncresolver
import dns.exception
import dns.reversename

DEFAULT_TIMEOUT = 5.0
DEFAULT_LIFETIME = 8.0

DNSBL_ZONES = {
    "Spamhaus ZEN": "zen.spamhaus.org",
    "Barracuda": "b.barracudacentral.org",
    "SpamCop": "bl.spamcop.net",
    "SORBS": "dnsbl.sorbs.net",
    "UCEPROTECT L1": "dnsbl-1.uceprotect.net",
    "PSBL": "psbl.surriel.com",
    "DroneBL": "dnsbl.dronebl.org",
}

SPAMHAUS_CODES = {
    "127.0.0.2": "SBL listed",
    "127.0.0.3": "SBL/CSS listed",
    "127.0.0.4": "XBL listed",
    "127.0.0.9": "SBL DROP",
    "127.0.0.10": "PBL ISP maintained",
    "127.0.0.11": "PBL Spamhaus maintained",
}

QUERY_ERROR = "127.0.0.1"
DNSBL_NET = ipaddress.ip_network("127.0.0.0/8")
BLOCKED_NET = ipaddress.ip_network("127.255.255.0/24")

DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "k2",
    "s1",
    "s2",
    "mail",
    "dkim",
    "mandrill",
    "zoho",
)


def classify_dnsbl_answers(answers: list[str]) -> tuple[bool, list[str], str | None]:
    """Return (listed, codes, error) for DNSBL A answers.

    Only 127.0.0.0/8 answers are meaningful; 127.255.255.0/24 means the zone
    refused the query, 127.0.0.1 is a generic query error, and anything outside
    127.0.0.0/8 is not a valid DNSBL reply (e.g. a resolver hijack).
    """
    if not answers:
        return False, [], None
    blocked = 0
    real: list[str] = []
    invalid = 0
    for answer in answers:
        try:
            addr = ipaddress.ip_address(answer)
        except ValueError:
            invalid += 1
            continue
        if addr not in DNSBL_NET:
            invalid += 1
        elif addr in BLOCKED_NET:
            blocked += 1
        elif str(addr) == QUERY_ERROR:
            blocked += 1
        else:
            real.append(str(addr))
    if real:
        return True, [SPAMHAUS_CODES.get(a, a) for a in real], None
    if blocked:
        return False, [], "query blocked or rate-limited"
    if invalid:
        return False, [], "unexpected lookup answer"
    return False, [], None


def resolver() -> dns.asyncresolver.Resolver:
    res = dns.asyncresolver.Resolver(configure=True)
    res.timeout = DEFAULT_TIMEOUT
    res.lifetime = DEFAULT_LIFETIME
    return res


async def resolve(host: str, rtype: str, res: dns.asyncresolver.Resolver | None = None) -> list[str]:
    res = res or resolver()
    try:
        answer = await res.resolve(host, rtype, raise_on_no_answer=False)
    except (dns.exception.DNSException, OSError):
        return []
    if answer.rrset is None:
        return []
    return [str(r).strip('"').rstrip(".") for r in answer.rrset]


async def reverse_name(ip: str) -> list[str]:
    try:
        rev = dns.reversename.from_address(ip)
    except Exception:
        return []
    return await resolve(str(rev), "PTR")


async def forward_confirm(hostname: str, ip: str) -> bool:
    addrs = await resolve(hostname, "AAAA" if ":" in ip else "A")
    return ip in addrs


async def dnsbl_check(ip: str) -> list[dict[str, Any]]:
    if ":" in ip:
        return []
    reversed_ip = ".".join(reversed(ip.split(".")))
    res = resolver()

    async def one(name: str, zone: str) -> dict[str, Any]:
        answers = await resolve(f"{reversed_ip}.{zone}", "A", res)
        listed, codes, error = classify_dnsbl_answers(answers)
        entry: dict[str, Any] = {"name": name, "zone": zone, "listed": listed, "codes": codes}
        if error:
            entry["error"] = error
        return entry

    return list(await asyncio.gather(*(one(n, z) for n, z in DNSBL_ZONES.items())))


async def tor_exit_check(http, ip: str) -> Optional[bool]:
    text = await http.get_text("https://check.torproject.org/torbulkexitlist")
    if text is None:
        return None
    return ip in {line.strip() for line in text.splitlines() if line.strip()}


def _cert_fields(cert: dict[str, Any], der: bytes | None) -> dict[str, Any]:
    if cert:
        return {
            "issuer": dict(x[0] for x in cert.get("issuer", []) if x),
            "subject": dict(x[0] for x in cert.get("subject", []) if x),
            "not_after": cert.get("notAfter"),
            "not_before": cert.get("notBefore"),
            "sans": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:20],
            "serial": cert.get("serialNumber"),
        }
    if not der:
        return {}
    try:
        from cryptography import x509
    except ImportError:
        return {}
    try:
        parsed = x509.load_der_x509_certificate(der)
        not_after = getattr(parsed, "not_valid_after_utc", None) or parsed.not_valid_after
        not_before = getattr(parsed, "not_valid_before_utc", None) or parsed.not_valid_before
        san = parsed.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = san.get_values_for_type(x509.DNSName)[:20]
    except Exception:
        return {}
    return {
        "issuer": {attr.oid._name: attr.value for attr in parsed.issuer},
        "subject": {attr.oid._name: attr.value for attr in parsed.subject},
        "not_after": not_after.strftime("%b %d %H:%M:%S %Y GMT"),
        "not_before": not_before.strftime("%b %d %H:%M:%S %Y GMT"),
        "sans": sans,
        "serial": str(parsed.serial_number),
    }


async def tls_info(host: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    import ssl

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    try:
        obj = writer.get_extra_info("ssl_object")
        cert = obj.getpeercert() or {}
        der = obj.getpeercert(binary_form=True)
        cipher = obj.cipher()
        return {
            "version": obj.version(),
            "cipher": cipher[0] if cipher else None,
            "bits": cipher[2] if cipher and len(cipher) > 2 else None,
            **_cert_fields(cert, der),
        }
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def http_probe(http, url: str, max_redirects: int = 3) -> dict[str, Any]:
    status, payload, headers, final = await http.get_raw(url, allow_redirects=True, max_redirects=max_redirects)
    if status is None:
        return {"error": final}
    body = payload if isinstance(payload, str) else ""
    title = ""
    low = body.lower()
    if "<title" in low:
        start = low.find("<title")
        end = low.find("</title>", start)
        if end > start:
            title = body[body.find(">", start) + 1 : end].strip()[:120]
    security = {
        k: headers.get(k)
        for k in (
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
        )
        if headers.get(k)
    }
    return {
        "status": status,
        "final_url": final,
        "server": headers.get("Server"),
        "powered_by": headers.get("X-Powered-By"),
        "content_type": headers.get("Content-Type"),
        "title": title,
        "security_headers": security,
        "redirected": final.rstrip("/") != url.rstrip("/"),
    }


def parse_spf(spf: list[str]) -> dict[str, Any]:
    record = spf[0] if spf else ""
    tokens = record.lower().split()
    policy = next((token for token in tokens if token in ("+all", "-all", "~all", "?all")), None)
    if policy is None and "all" in tokens:
        policy = "+all"
    lookups = sum(
        1
        for token in tokens
        if token == "a"
        or token == "mx"
        or token == "ptr"
        or token.startswith(("include:", "exists:", "redirect="))
    )
    return {
        "present": bool(record),
        "record": record,
        "policy": policy or "none",
        "lookups": lookups,
        "multiple": len(spf) > 1,
        "too_many_lookups": lookups > 10,
    }


def parse_dmarc(dmarc: list[str]) -> dict[str, Any]:
    record = dmarc[0] if dmarc else ""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip().lower()
    return {
        "present": bool(record),
        "record": record,
        "policy": tags.get("p", "none"),
        "subdomain_policy": tags.get("sp"),
        "pct": tags.get("pct"),
        "rua": tags.get("rua"),
    }


def _wildcard_label() -> str:
    return "zz" + secrets.token_hex(4)


def _dkim_key_present(value: str) -> bool:
    for part in value.split(";"):
        if part.strip().lower().startswith("p="):
            return bool(part.split("=", 1)[1].strip())
    return False


def parse_dkim(selectors: dict[str, str]) -> dict[str, Any]:
    active = {sel: value for sel, value in selectors.items() if _dkim_key_present(value)}
    empty = [sel for sel in selectors if sel not in active]
    return {
        "present": bool(active),
        "selectors": list(active),
        "empty": empty,
        "empty_only": bool(selectors) and not active,
    }


async def dns_records(domain: str) -> dict[str, Any]:
    res = resolver()
    types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]
    results = await asyncio.gather(*(resolve(domain, t, res) for t in types))
    data: dict[str, Any] = {t: v for t, v in zip(types, results, strict=False) if v}
    dmarc, wildcard, *dkim_results = await asyncio.gather(
        resolve(f"_dmarc.{domain}", "TXT", res),
        resolve(f"{_wildcard_label()}._domainkey.{domain}", "TXT", res),
        *(resolve(f"{sel}._domainkey.{domain}", "TXT", res) for sel in DKIM_SELECTORS),
    )
    if dmarc:
        data["DMARC"] = dmarc
    spf = [t for t in data.get("TXT", []) if t.lower().startswith("v=spf1")]
    if spf:
        data["SPF"] = spf
    wildcard_value = wildcard[0] if wildcard else None
    selectors = {
        sel: records[0]
        for sel, records in zip(DKIM_SELECTORS, dkim_results, strict=False)
        if records and records[0] != wildcard_value
    }
    dkim_info = parse_dkim(selectors)
    if dkim_info["selectors"]:
        active = {sel: selectors[sel] for sel in dkim_info["selectors"]}
        data["DKIM"] = [f"{sel}: {value}" for sel, value in active.items()]
    data["SPF_INFO"] = parse_spf(spf)
    data["DMARC_INFO"] = parse_dmarc(dmarc)
    data["DKIM_INFO"] = dkim_info
    return data


async def resolve_host(host: str) -> list[str]:
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, None), timeout=6
        )
    except (OSError, asyncio.TimeoutError):
        return []
    out: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out
