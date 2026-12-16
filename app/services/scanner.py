from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

from app.services import dns, geo, rdap, whois
from app.services.netutils import (
    age_days,
    days_until,
    elapsed_ms,
    fmt_date,
    human_age,
    ip_scope,
    now_iso,
    parse_asn,
    parse_ip,
    rir_label,
    truncate,
)

Row = tuple[str, str]
Section = dict[str, Any]


def _section(key: str, title: str, icon: str, rows: list[Row], notes: list[str] | None = None) -> Section:
    clean = [(label, str(value)) for label, value in rows if value not in (None, "", [], {})]
    return {"key": key, "title": title, "icon": icon, "rows": clean, "notes": notes or []}


def _yn(value: Optional[bool]) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def _verdict(risk: int) -> str:
    if risk >= 60:
        return "high"
    if risk >= 30:
        return "medium"
    if risk > 0:
        return "low"
    return "clean"


def _dnsbl_rows(dnsbl: list[dict[str, Any]]) -> tuple[list[Row], list[str]]:
    rows: list[Row] = []
    for entry in dnsbl:
        if entry.get("listed"):
            value = "listed · " + ", ".join(entry["codes"])
        elif entry.get("error"):
            value = f"n/a · {entry['error']}"
        else:
            value = "clean"
        rows.append((entry["name"], value))
    blocked = any(entry.get("error") for entry in dnsbl)
    notes = (
        ["Some DNSBL zones refuse queries from public resolvers (127.255.255.x); those are marked n/a."]
        if blocked
        else []
    )
    return rows, notes


def _ip_threat(
    intel: dict[str, Any],
    dnsbl: list[dict[str, Any]],
    tor: Optional[bool],
    shodan: dict[str, Any],
    lead: list[Row] | None = None,
) -> tuple[list[Row], int]:
    """Return threat-intel rows and a 0-100 risk score for an address."""
    listed = [entry for entry in dnsbl if entry.get("listed")]
    checked = [entry for entry in dnsbl if not entry.get("error")]
    blocked = [entry for entry in dnsbl if entry.get("error")]
    risk = 0
    if tor:
        risk += 45
    if any("Spamhaus" in entry["name"] for entry in listed):
        risk += 30
    risk += min(25, 5 * len(listed))
    if intel.get("hosting"):
        risk += 5
    if intel.get("proxy"):
        risk += 10
    if shodan.get("vulns"):
        risk += min(20, 5 * len(shodan["vulns"]))
    risk = min(risk, 100)

    def flag(key: str) -> Optional[str]:
        value = (intel.get("ipapi_is") or {}).get(key)
        return _yn(value) if value is not None else None

    rows: list[Row] = list(lead or [])
    rows.extend(
        [
            ("Verdict", f"{_verdict(risk)} (score {risk}/100)"),
            ("Tor exit node", _yn(tor) if tor is not None else "unavailable"),
            ("DNSBL hits", f"{len(listed)}/{len(checked)}" if checked else None),
            ("DNSBL blocked", f"{len(blocked)} zones rate-limited" if blocked else None),
            ("Datacenter / hosting", _yn(intel.get("hosting")) if intel.get("hosting") is not None else None),
            ("Open proxy", _yn(intel.get("proxy")) if intel.get("proxy") is not None else None),
            ("Mobile network", _yn(intel.get("mobile")) if intel.get("mobile") is not None else None),
            ("InternetDB tags", ", ".join(shodan.get("tags", [])[:8]) if shodan.get("tags") else None),
            ("Known vulns", ", ".join(shodan.get("vulns", [])[:8]) if shodan.get("vulns") else None),
            ("CPEs", ", ".join(shodan.get("cpes", [])[:3]) if shodan.get("cpes") else None),
            ("Abuser flag", flag("is_abuser")),
            ("Crawler / bot", flag("is_crawler")),
            ("VPN", flag("is_vpn")),
            ("Tor (ipapi.is)", flag("is_tor")),
            ("Relay", flag("is_relay")),
            ("Bogon", flag("is_bogon")),
        ]
    )
    if listed:
        rows.append(("Listed on", ", ".join(entry["name"] for entry in listed)))
    return rows, risk


def _domain_hygiene(
    records: dict[str, Any],
    tls_info: dict[str, Any],
    probe: dict[str, Any],
    dnssec: Optional[str],
    remaining: Optional[int],
) -> tuple[list[Row], int]:
    security = probe.get("security_headers") or {}
    probe_ok = bool(probe) and not probe.get("error") and (probe.get("status") or 0) > 0
    tls_ok = bool(tls_info) and not tls_info.get("error")
    cert_left = days_until(tls_info.get("not_after")) if tls_ok and tls_info.get("not_after") else None
    spf = dns.parse_spf(records.get("SPF") or [])
    dmarc = dns.parse_dmarc(records.get("DMARC") or [])
    dkim = dns.parse_dkim(
        {
            str(item).split(":", 1)[0]: str(item).split(":", 1)[1] if ":" in str(item) else ""
            for item in records.get("DKIM") or []
        }
    )

    if dkim["present"]:
        dkim_text = "selectors: " + ", ".join(dkim["selectors"])
    elif dkim.get("empty_only"):
        dkim_text = "empty key (p=)"
    else:
        dkim_text = "missing"
    rows: list[Row] = [
        ("SPF", f"{spf['policy']} · {spf['lookups']} lookups" if spf["present"] else "missing"),
        ("DMARC", f"p={dmarc['policy']}" if dmarc["present"] else "missing"),
        ("DKIM", dkim_text),
        ("DNSSEC", dnssec),
    ]
    if spf["multiple"]:
        rows.append(("SPF warning", "multiple SPF records"))
    if spf["too_many_lookups"]:
        rows.append(("SPF warning", "more than 10 DNS lookups"))
    if dkim.get("empty") and dkim["present"]:
        rows.append(("DKIM note", "empty selectors: " + ", ".join(dkim["empty"])))
    if probe_ok:
        rows.extend(
            [
                ("HSTS", security.get("Strict-Transport-Security") or "missing"),
                ("CSP", "present" if security.get("Content-Security-Policy") else "missing"),
                ("X-Frame-Options", security.get("X-Frame-Options") or "missing"),
                ("X-Content-Type-Options", security.get("X-Content-Type-Options") or "missing"),
                ("Referrer-Policy", security.get("Referrer-Policy") or "missing"),
                ("Permissions-Policy", "present" if security.get("Permissions-Policy") else "missing"),
            ]
        )
    elif probe:
        rows.append(("HTTP probe", "unavailable"))
    if cert_left is not None:
        rows.append(("Cert valid for", f"{cert_left} days" if cert_left >= 0 else "expired"))
    elif tls_ok and tls_info.get("not_after"):
        rows.append(("Cert expires", fmt_date(tls_info.get("not_after"))))

    risk = 0
    if remaining is not None:
        if remaining < 0:
            risk += 45
        elif remaining < 30:
            risk += 20
    if not spf["present"]:
        risk += 10
    elif spf["policy"] == "+all":
        risk += 15
    elif spf["policy"] in ("~all", "?all", "none"):
        risk += 5
    if spf["too_many_lookups"] or spf["multiple"]:
        risk += 5
    if not dmarc["present"]:
        risk += 10
    elif dmarc["policy"] == "none":
        risk += 5
    if not dkim["present"]:
        risk += 5
    if dnssec and "unsigned" in dnssec.lower():
        risk += 5
    if tls_info.get("error"):
        risk += 15
    elif cert_left is not None:
        if cert_left < 0:
            risk += 20
        elif cert_left < 14:
            risk += 15
        elif cert_left < 30:
            risk += 5
    if probe_ok:
        if not security.get("Strict-Transport-Security"):
            risk += 8
        if not security.get("Content-Security-Policy"):
            risk += 4
        if not security.get("X-Frame-Options"):
            risk += 3
        if not security.get("X-Content-Type-Options"):
            risk += 3
        if not security.get("Referrer-Policy"):
            risk += 2
    return rows, risk


def raw_export(result: dict) -> str:
    lines = [
        "IP INTEL - FULL REPORT",
        f"Target  : {result.get('target')}",
        f"Kind    : {result.get('kind')}",
    ]
    if result.get("generated"):
        lines.append(f"Scanned : {result['generated']}")
    if result.get("verdict"):
        lines.append(f"Verdict : {result['verdict']} (score {result.get('risk', 0)}/100)")
    if result.get("asn"):
        lines.append(f"ASN     : AS{result['asn']}")
    lines.append(f"Elapsed : {result.get('elapsed_ms', 0)} ms")
    for warning in result.get("warnings") or []:
        lines.append(f"Warning : {warning}")
    lines.append("")
    for section in result.get("sections", []):
        lines.append(f"== {section.get('title') or section.get('key')} ==")
        for label, value in section.get("rows", []):
            lines.append(f"{label}: {value}")
        for note in section.get("notes") or []:
            lines.append(f"Note: {note}")
        lines.append("")
    sources = result.get("sources") or []
    if sources:
        lines.append(f"Sources: {', '.join(sources)}")
    return "\n".join(lines).rstrip() + "\n"


async def scan_ip(http, ip: str) -> dict:
    start = time.monotonic()
    addr = parse_ip(ip)
    assert addr is not None
    scope = ip_scope(addr)

    intel_task = geo.ip_intel(http, ip) if scope == "global" else asyncio.sleep(0, result={})
    rdap_task = rdap.fetch_ip(http, ip) if scope == "global" else asyncio.sleep(0, result={})
    ptr_task = dns.reverse_name(ip)
    dnsbl_task = dns.dnsbl_check(ip) if scope == "global" else asyncio.sleep(0, result=[])
    tor_task = dns.tor_exit_check(http, ip) if scope == "global" else asyncio.sleep(0, result=None)
    whois_task = whois.whois_ip(ip) if scope == "global" else asyncio.sleep(0, result={})
    shodan_task = geo.internetdb(http, ip) if scope == "global" else asyncio.sleep(0, result={})

    intel, rd, ptr, dnsbl, tor, legacy, shodan = await asyncio.gather(
        intel_task, rdap_task, ptr_task, dnsbl_task, tor_task, whois_task, shodan_task, return_exceptions=True
    )
    intel = intel if isinstance(intel, dict) else {}
    rd = rd if isinstance(rd, dict) else {}
    ptr = ptr if isinstance(ptr, list) else []
    dnsbl = dnsbl if isinstance(dnsbl, list) else []
    legacy = legacy if isinstance(legacy, dict) else {}
    shodan = shodan if isinstance(shodan, dict) else {}

    hostname = intel.get("hostname")
    ptr_name = ptr[0] if ptr else None
    confirmed = await dns.forward_confirm(ptr_name, ip) if ptr_name else False
    asn = intel.get("asn")
    if not asn:
        origins = legacy.get("origin") or []
        asn = parse_asn(str(origins[0])) if origins else None

    sections: list[Section] = []
    warnings: list[str] = []
    sources: list[str] = []
    risk = 0
    verdict: Optional[str] = None
    if intel.get("sources"):
        sources.extend(intel["sources"])
    if rd and not rd.get("error"):
        sources.append("RDAP")
    if legacy.get("rir"):
        sources.append(f"WHOIS {legacy['rir']}")
    if dnsbl:
        sources.append("DNSBL")
    if tor is not None:
        sources.append("Tor exit list")
    if shodan:
        sources.append("InternetDB")

    overview_rows: list[Row] = [
        ("IP address", ip),
        ("Version", intel.get("type") or ("IPv6" if ":" in ip else "IPv4")),
        ("Scope", scope),
        ("Reverse DNS", ptr_name or "none"),
        ("FCrDNS", "confirmed" if confirmed else ("unconfirmed" if ptr_name else "n/a")),
        ("Hostname", hostname),
        ("Open ports", ", ".join(str(p) for p in shodan.get("ports", [])[:16]) if shodan.get("ports") else None),
        ("Anycast", _yn(intel.get("anycast")) if intel.get("anycast") is not None else None),
    ]
    sections.append(_section("overview", "Overview", "🌐", overview_rows))

    if scope != "global":
        warnings.append(
            "This address is not globally routable, so registry, geolocation and threat lookups are skipped."
        )
    else:
        geo_rows: list[Row] = [
            ("Country", f"{intel.get('flag') or ''} {intel.get('country') or 'n/a'}".strip()),
            ("Country code", intel.get("country_code")),
            ("Region", intel.get("region")),
            ("City", intel.get("city")),
            ("Postal code", intel.get("postal")),
            ("Continent", intel.get("continent")),
            (
                "Coordinates",
                f"{intel['lat']}, {intel['lon']}"
                if intel.get("lat") is not None and intel.get("lon") is not None
                else None,
            ),
            ("Timezone", f"{intel.get('timezone')} ({intel.get('utc')})" if intel.get("timezone") else None),
            ("Calling code", f"+{intel['calling_code']}" if intel.get("calling_code") else None),
            ("Capital", intel.get("capital")),
            ("Currency", intel.get("currency")),
            ("EU member", _yn(intel.get("is_eu")) if intel.get("is_eu") is not None else None),
        ]
        sections.append(_section("geo", "Geolocation", "📍", geo_rows))

        net_rows: list[Row] = [
            ("ASN", f"AS{asn}" if asn else None),
            ("AS name", intel.get("as_name")),
            ("Organisation", intel.get("org")),
            ("ISP", intel.get("isp")),
            ("AS domain", intel.get("as_domain")),
            ("Announced CIDR", ", ".join(rd.get("cidrs", [])[:4]) if rd.get("cidrs") else None),
            ("Route object", ", ".join(legacy.get("route", [])[:4]) if legacy.get("route") else None),
            ("Origin", ", ".join(legacy.get("origin", [])[:4]) if legacy.get("origin") else None),
        ]
        sections.append(_section("network", "Network & ASN", "🛰", net_rows))

        events = rd.get("events") or {}
        rdap_rows: list[Row] = [
            ("Handle", rd.get("handle")),
            ("Network name", rd.get("name")),
            ("Allocation type", rd.get("type")),
            ("Range", f"{rd.get('start')} – {rd.get('end')}" if rd.get("start") else None),
            ("Parent handle", rd.get("parent")),
            ("Registry", rd.get("port43")),
            ("Country", rd.get("country")),
            ("Status", ", ".join(rd.get("status", []))),
            ("Registered", fmt_date(events.get("registration")) if events.get("registration") else None),
            ("Last changed", fmt_date(events.get("last changed")) if events.get("last changed") else None),
            ("Abuse contact", (rd.get("abuse") or {}).get("email")),
            ("Registrant", (rd.get("registrar") or {}).get("org") or (rd.get("registrar") or {}).get("fn")),
        ]
        sections.append(
            _section(
                "rdap",
                "RDAP Registry",
                "📋",
                rdap_rows,
                [rd["remarks"]] if rd.get("remarks") else [],
            )
        )

        legacy_rows: list[Row] = [
            ("RIR", (legacy.get("rir") or "n/a").upper()),
            ("Netname", legacy.get("netname")),
            ("Organisation", legacy.get("org")),
            ("Country", legacy.get("country")),
            ("Created", fmt_date(legacy.get("created")) if legacy.get("created") else None),
            ("Updated", fmt_date(legacy.get("updated")) if legacy.get("updated") else None),
            ("Status", ", ".join(legacy.get("status", [])[:4])),
            ("Maintainer", ", ".join(legacy.get("mnt_by", [])[:3])),
            ("Abuse email", legacy.get("abuse_email")),
            ("Servers", ", ".join(legacy.get("servers", []))),
        ]
        sections.append(_section("whois", "Legacy WHOIS", "📜", legacy_rows))

        threat_rows, risk = _ip_threat(intel, dnsbl, tor, shodan)
        sections.append(_section("threat", "Threat Intelligence", "🛡", threat_rows))

        if dnsbl:
            bl_rows, notes = _dnsbl_rows(dnsbl)
            sections.append(_section("blacklists", "Blacklist Detail", "🧪", bl_rows, notes))

        if shodan:
            exposed: list[Row] = [
                ("Open ports", ", ".join(str(p) for p in shodan.get("ports", [])) or None),
                ("Hostnames", ", ".join(shodan.get("hostnames", [])[:6])),
                ("Tags", ", ".join(shodan.get("tags", [])[:10])),
                ("CPEs", ", ".join(shodan.get("cpes", [])[:5])),
                ("Vulnerabilities", ", ".join(shodan.get("vulns", [])[:10])),
                ("Source", "internetdb.shodan.io · " + ip),
            ]
            sections.append(_section("exposure", "Exposed Services (Shodan)", "🔎", exposed))

        abuse = rd.get("abuse") or {}
        contact_rows: list[Row] = [
            ("Registry abuse", legacy.get("abuse_email")),
            ("RDAP abuse email", abuse.get("email")),
            ("RDAP abuse phone", abuse.get("phone")),
            ("RDAP abuse org", abuse.get("org")),
            ("Tech contact", (rd.get("tech") or {}).get("email")),
            ("Admin contact", (rd.get("admin") or {}).get("email")),
            ("RDAP handle", abuse.get("handle")),
            ("Registry link", f"https://rdap.org/ip/{ip}"),
        ]
        sections.append(_section("abuse", "Abuse & Contacts", "🚨", contact_rows))
        verdict = _verdict(risk)

    result = {
        "kind": "ip",
        "target": ip,
        "title": hostname or ip,
        "asn": asn,
        "sections": sections,
        "warnings": warnings,
        "sources": sources,
        "risk": risk,
        "verdict": verdict,
        "elapsed_ms": elapsed_ms(start),
        "generated": now_iso(),
    }
    return result


async def scan_domain(http, domain: str) -> dict:
    start = time.monotonic()
    rdap_task = rdap.fetch_domain(http, domain)
    whois_task = whois.whois_domain(domain)
    dns_task = dns.dns_records(domain)
    rd, legacy, records = await asyncio.gather(rdap_task, whois_task, dns_task, return_exceptions=True)
    rd = rd if isinstance(rd, dict) else {}
    legacy = legacy if isinstance(legacy, dict) else {}
    records = records if isinstance(records, dict) else {}

    resolved: list[str] = []
    for key in ("A", "AAAA"):
        for value in records.get(key, []):
            if value not in resolved:
                resolved.append(value)

    primary = resolved[0] if resolved else None
    intel: dict = {}
    tls_info: dict = {}
    probe: dict = {}
    dnsbl: list = []
    tor: Optional[bool] = None
    shodan: dict = {}
    if primary:
        intel, tls_info, probe, dnsbl, tor, shodan = await asyncio.gather(
            geo.ip_intel(http, primary),
            dns.tls_info(domain),
            dns.http_probe(http, f"https://{domain}"),
            dns.dnsbl_check(primary),
            dns.tor_exit_check(http, primary),
            geo.internetdb(http, primary),
            return_exceptions=True,
        )
    intel = intel if isinstance(intel, dict) else {}
    tls_info = tls_info if isinstance(tls_info, dict) else {}
    probe = probe if isinstance(probe, dict) else {}
    dnsbl = dnsbl if isinstance(dnsbl, list) else []
    shodan = shodan if isinstance(shodan, dict) else {}
    tor = tor if isinstance(tor, bool) else None

    events = rd.get("events") or {}
    created = events.get("registration") or legacy.get("created")
    updated = events.get("last changed") or legacy.get("updated")
    expires = events.get("expiration") or legacy.get("expires")
    remaining = days_until(expires)
    age = age_days(created)

    warnings: list[str] = []
    if remaining is not None and remaining < 0:
        warnings.append("Registration has expired.")
    elif remaining is not None and remaining < 30:
        warnings.append(f"Registration expires in {remaining} days.")
    if legacy.get("error") == "Domain not found in registry":
        warnings.append("Domain is not registered in its registry (WHOIS has no match).")
    elif not created and not rd.get("handle") and not legacy.get("registrar"):
        warnings.append("No registry record found — the domain may not be registered.")
    if not resolved:
        warnings.append("Domain does not resolve to any A/AAAA record.")

    sections: list[Section] = []
    sources: list[str] = []
    risk = 0
    verdict: Optional[str] = None
    if rd and not rd.get("error"):
        sources.append("RDAP")
    if legacy.get("server"):
        sources.append(f"WHOIS {legacy['server']}")
    if records:
        sources.append("DNS")
    if tls_info and not tls_info.get("error"):
        sources.append("TLS")
    if dnsbl:
        sources.append("DNSBL")
    if tor is not None:
        sources.append("Tor exit list")
    if shodan:
        sources.append("InternetDB")

    registrar = rd.get("registrar") or {}
    public_ids = registrar.get("publicIds")
    iana_id = public_ids[0].get("identifier") if isinstance(public_ids, list) and public_ids else None
    registrant = rd.get("registrant") or {}
    secure_dns = rd.get("secure_dns")
    dnssec = ("signed" if secure_dns else "unsigned") if secure_dns is not None else legacy.get("dnssec")
    abuse = rd.get("abuse") or {}
    reg_rows: list[Row] = [
        ("Domain", rd.get("ldh") or legacy.get("ldh") or domain),
        ("Unicode name", rd.get("unicode")),
        ("Registry ID", rd.get("handle")),
        ("Registrar", registrar.get("fn") or legacy.get("registrar")),
        ("Registrar IANA", iana_id),
        ("Created", fmt_date(created) if created else None),
        ("Domain age", human_age(age) if age is not None else None),
        ("Updated", fmt_date(updated) if updated else None),
        ("Expires", fmt_date(expires) if expires else None),
        ("Time left", human_age(remaining) if remaining is not None else None),
        ("Status", ", ".join((rd.get("status") or legacy.get("status") or [])[:6])),
        ("DNSSEC", dnssec),
        ("Registrant", registrant.get("org") or registrant.get("fn") or legacy.get("registrant")),
    ]
    sections.append(_section("registration", "Registration", "📋", reg_rows))
    if rd.get("remarks"):
        sections[-1]["notes"] = [rd["remarks"]]

    nameservers = rd.get("nameservers") or legacy.get("nameservers") or records.get("NS", [])
    ns_rows: list[Row] = [
        ("Nameservers", ", ".join(nameservers[:6])),
        ("NS count", str(len(nameservers)) if nameservers else None),
        ("SOA", records.get("SOA", [None])[0]),
    ]
    sections.append(_section("nameservers", "Nameservers", "🧭", ns_rows))

    dns_rows: list[Row] = []
    for rtype in ("A", "AAAA", "MX", "CNAME", "TXT", "CAA", "DMARC", "SPF"):
        values = records.get(rtype)
        if values:
            dns_rows.append((rtype, "; ".join(values[:4])))
    if records.get("DKIM"):
        dns_rows.append(("DKIM selectors", ", ".join(records["DKIM"])[:240]))
    sections.append(_section("dns", "DNS Records", "🌐", dns_rows))

    if primary:
        asn = intel.get("asn")
        ip_rows: list[Row] = [
            ("Resolved IPs", ", ".join(resolved[:4])),
            ("Country", f"{intel.get('flag') or ''} {intel.get('country') or 'n/a'}".strip()),
            ("City", f"{intel.get('city') or ''} {intel.get('region') or ''}".strip()),
            ("ASN", f"AS{asn}" if asn else None),
            ("Organisation", intel.get("org")),
            ("ISP", intel.get("isp")),
            ("Hostname", intel.get("hostname")),
            ("Anycast", _yn(intel.get("anycast")) if intel.get("anycast") is not None else None),
            ("Hosting", _yn(intel.get("hosting")) if intel.get("hosting") is not None else None),
            ("Abuse email", (rd.get("abuse") or {}).get("email") or legacy.get("abuse_email")),
        ]
        sections.append(_section("hosting", "Resolved Host", "🛰", ip_rows))

        security = probe.get("security_headers") or {}
        issuer = tls_info.get("issuer") or {}
        cipher = (
            f"{tls_info.get('cipher')} ({tls_info.get('bits')} bit)" if tls_info.get("cipher") else None
        )
        tls_rows: list[Row] = [
            ("HTTP status", str(probe.get("status")) if probe.get("status") else None),
            ("Final URL", probe.get("final_url")),
            ("Page title", truncate(probe.get("title") or "", 80)),
            ("Server", probe.get("server")),
            ("Powered by", probe.get("powered_by")),
            ("TLS version", tls_info.get("version")),
            ("Cipher", cipher),
            ("Issuer", issuer.get("organizationName") or issuer.get("commonName")),
            ("Common name", (tls_info.get("subject") or {}).get("commonName")),
            ("Certificate expires", tls_info.get("not_after")),
            ("SAN entries", str(len(tls_info.get("sans", []))) if tls_info.get("sans") else None),
            ("HSTS", security.get("Strict-Transport-Security")),
            ("CSP", "present" if security.get("Content-Security-Policy") else None),
            ("X-Frame-Options", security.get("X-Frame-Options")),
            ("X-Content-Type", security.get("X-Content-Type-Options")),
        ]
        if tls_info.get("error"):
            tls_rows.append(("TLS error", tls_info["error"]))
        if probe.get("error"):
            tls_rows.append(("HTTP error", probe["error"]))
        sections.append(_section("tls", "HTTP & TLS", "🔐", tls_rows))

        threat_rows, ip_risk = _ip_threat(intel, dnsbl, tor, shodan, lead=[("Resolved IP", primary)])
        sections.append(_section("threat", "Threat Intelligence", "🛡", threat_rows))

        if dnsbl:
            bl_rows, notes = _dnsbl_rows(dnsbl)
            sections.append(_section("blacklists", "Blacklist Detail", "🧪", bl_rows, notes))
    else:
        asn = None
        ip_risk = 0

    contact_rows: list[Row] = [
        ("Registrar abuse", abuse.get("email") or legacy.get("abuse_email")),
        ("Abuse phone", abuse.get("phone")),
        ("Registrar org", abuse.get("org") or abuse.get("fn") or registrar.get("fn")),
        ("Registrant", registrant.get("org") or registrant.get("fn") or legacy.get("registrant")),
        ("Registrant country", registrant.get("country")),
        ("RDAP handle", rd.get("handle")),
        ("RDAP link", f"https://rdap.org/domain/{domain}"),
    ]
    sections.append(_section("contacts", "Contacts", "🚨", contact_rows))

    hygiene_rows, hygiene_risk = _domain_hygiene(records, tls_info, probe, dnssec, remaining)
    sections.append(_section("hygiene", "Domain Hygiene", "🩺", hygiene_rows))
    risk = min(hygiene_risk + ip_risk, 100)
    verdict = _verdict(risk)

    return {
        "kind": "domain",
        "target": domain,
        "title": domain,
        "asn": asn,
        "sections": sections,
        "warnings": warnings,
        "sources": sources,
        "risk": risk,
        "verdict": verdict,
        "elapsed_ms": elapsed_ms(start),
        "generated": now_iso(),
    }


async def scan_asn(http, asn: int) -> dict:
    start = time.monotonic()
    rd_task = rdap.fetch_asn(http, asn)
    intel_task = geo.asn_intel(http, asn)
    whois_task = whois.whois_asn(asn)
    cymru_task = whois.whois_asn_cymru(asn)
    rd, intel, legacy, cymru = await asyncio.gather(
        rd_task, intel_task, whois_task, cymru_task, return_exceptions=True
    )
    rd = rd if isinstance(rd, dict) else {}
    intel = intel if isinstance(intel, dict) else {}
    legacy = legacy if isinstance(legacy, dict) else {}
    cymru = cymru if isinstance(cymru, dict) else {}

    sections: list[Section] = []
    sources: list[str] = []
    if intel.get("holder"):
        sources.append("RIPEstat")
    if rd and not rd.get("error"):
        sources.append("RDAP")
    if legacy.get("server"):
        sources.append(f"WHOIS {legacy['server']}")
    if cymru:
        sources.append("Team Cymru")

    events = rd.get("events") or {}
    registration = events.get("registration")
    allocated = cymru.get("allocated") or (fmt_date(registration) if registration else None)
    rdap_entities = rd.get("entities") or []
    rdap_abuse = next(
        (e for e in rdap_entities if "abuse" in [str(r).lower() for r in e.get("roles", [])]), {}
    )
    overview_rows: list[Row] = [
        ("ASN", f"AS{asn}"),
        ("Holder", intel.get("holder") or legacy.get("org")),
        ("AS name", legacy.get("name") or cymru.get("as_name")),
        ("Organisation", legacy.get("org")),
        ("Country", legacy.get("country") or cymru.get("country")),
        (
            "Registry",
            rir_label(cymru.get("registry") or legacy.get("server") or rd.get("port43") or ""),
        ),
        ("Announced", _yn(intel.get("announced")) if intel.get("announced") is not None else None),
        ("Allocated", allocated),
        ("Block", intel.get("block")),
        ("IPv4 prefixes", str(intel.get("ipv4_prefix_count")) if intel.get("ipv4_prefix_count") is not None else None),
        ("IPv6 prefixes", str(intel.get("ipv6_prefix_count")) if intel.get("ipv6_prefix_count") is not None else None),
        ("Total prefixes", str(intel.get("prefix_count")) if intel.get("prefix_count") is not None else None),
        ("Neighbours", str(intel.get("neighbour_count")) if intel.get("neighbour_count") is not None else None),
        ("Abuse email", legacy.get("abuse_email") or rdap_abuse.get("email")),
        ("Abuse phone", legacy.get("abuse_phone") or rdap_abuse.get("phone")),
        ("Registry link", f"https://rdap.org/autnum/{asn}" if rd and not rd.get("error") else None),
    ]
    sections.append(_section("overview", "ASN Overview", "🛰", overview_rows))

    route_rows: list[Row] = []
    prefixes = intel.get("prefixes") or []
    if prefixes:
        route_rows.append(("Sample prefixes", ", ".join(prefixes[:6])))
    neighbours = intel.get("neighbours") or []
    if neighbours:
        left = [f"AS{n['asn']}" for n in neighbours if n.get("type") == "left"][:8]
        right = [f"AS{n['asn']}" for n in neighbours if n.get("type") == "right"][:8]
        if left:
            route_rows.append(("Upstream / left", ", ".join(left)))
        if right:
            route_rows.append(("Downstream / right", ", ".join(right)))
    sections.append(_section("routing", "Routing", "🧭", route_rows))

    reg_rows: list[Row] = [
        ("Handle", rd.get("handle")),
        ("Name", rd.get("name")),
        ("Range", f"AS{rd.get('start')} – AS{rd.get('end')}" if rd.get("start") else None),
        ("Status", ", ".join(rd.get("status", []))),
        ("Registered", fmt_date(events.get("registration")) if events.get("registration") else None),
        ("Last changed", fmt_date(events.get("last changed")) if events.get("last changed") else None),
    ]
    sections.append(_section("rdap", "Registry (RDAP)", "📋", reg_rows))

    whois_rows: list[Row] = [
        ("Server", legacy.get("server")),
        ("as-name", legacy.get("name") or rd.get("name")),
        ("Organisation", legacy.get("org")),
        ("Org ID", legacy.get("org_id")),
        ("Country", legacy.get("country")),
        ("Created", fmt_date(legacy.get("created")) if legacy.get("created") else None),
        ("Updated", fmt_date(legacy.get("updated")) if legacy.get("updated") else None),
        ("Status", ", ".join(legacy.get("status", [])[:4])),
        ("Abuse email", legacy.get("abuse_email")),
        ("Abuse phone", legacy.get("abuse_phone")),
    ]
    sections.append(_section("whois", "Legacy WHOIS", "📜", whois_rows))

    return {
        "kind": "asn",
        "target": f"AS{asn}",
        "title": f"AS{asn}",
        "asn": asn,
        "sections": sections,
        "warnings": [],
        "sources": sources,
        "risk": 0,
        "verdict": None,
        "elapsed_ms": elapsed_ms(start),
        "generated": now_iso(),
    }
