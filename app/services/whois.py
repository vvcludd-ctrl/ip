from __future__ import annotations

import asyncio
from typing import Optional

IANA_WHOIS = ("whois.iana.org", 43)

QUERY_TIMEOUT = 8.0

TLD_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "info": "whois.afilias.net",
    "biz": "whois.biz",
    "io": "whois.nic.io",
    "co": "whois.nic.co",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "xyz": "whois.nic.xyz",
    "id": "whois.id",
    "co.id": "whois.pandi.or.id",
    "my.id": "whois.pandi.or.id",
    "uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "nl": "whois.domain-registry.nl",
    "fr": "whois.nic.fr",
    "au": "whois.auda.org.au",
    "ca": "whois.cira.ca",
    "jp": "whois.jprs.jp",
    "ru": "whois.tcinet.ru",
    "br": "whois.registro.br",
    "in": "whois.registry.in",
    "sg": "whois.sgnic.sg",
}

REGISTRY_SERVERS = set(TLD_SERVERS.values()) | {
    "whois.arin.net",
    "whois.ripe.net",
    "whois.apnic.net",
    "whois.lacnic.net",
    "whois.afrinic.net",
}


class WhoisError(Exception):
    pass


async def _query(host: str, query: str, timeout: float = QUERY_TIMEOUT) -> str:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, 43), timeout=timeout)
    except (OSError, asyncio.TimeoutError) as exc:
        raise WhoisError(f"connect {host}: {exc}") from exc
    try:
        writer.write((query + "\r\n").encode("utf-8", "ignore"))
        await writer.drain()
        chunks: list[bytes] = []
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(8192), timeout=timeout)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            if sum(len(c) for c in chunks) > 400_000:
                break
        return b"".join(chunks).decode("utf-8", "replace")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def parse_refer(raw: str) -> list[str]:
    out: list[str] = []
    for line in raw.splitlines():
        low = line.lower().strip()
        for prefix in ("refer:", "whois:", "referralserver:"):
            if low.startswith(prefix):
                value = line.split(":", 1)[1].strip()
                if value and not value.startswith("%"):
                    out.append(value.split()[0].lower())
    return out


def parse_fields(raw: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    last_key = None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith(("%", "#", ">>>", "NOTICE", "TERMS")):
            continue
        if ":" not in line:
            if last_key and line.startswith((" ", "\t")):
                fields[last_key][-1] += " " + line.strip()
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key:
            continue
        last_key = key
        fields.setdefault(key, []).append(value)
    return fields


def first(fields: dict[str, list[str]], *keys: str) -> Optional[str]:
    for key in keys:
        for value in fields.get(key.lower(), []):
            if value:
                return value
    return None


def all_values(fields: dict[str, list[str]], *keys: str) -> list[str]:
    out: list[str] = []
    for key in keys:
        for value in fields.get(key.lower(), []):
            if value and value not in out:
                out.append(value)
    return out


class WhoisResult:
    def __init__(self, query: str, server: str, raw: str, fields: dict[str, list[str]]):
        self.query = query
        self.server = server
        self.raw = raw
        self.fields = fields

    def get(self, *keys: str) -> Optional[str]:
        return first(self.fields, *keys)

    def get_all(self, *keys: str) -> list[str]:
        return all_values(self.fields, *keys)


async def whois_ip(ip: str) -> dict:
    result: dict = {"query": ip, "servers": [], "raw": "", "fields": {}}
    try:
        iana_raw = await _query(IANA_WHOIS[0], ip)
        result["servers"].append("whois.iana.org")
        result["iana"] = parse_fields(iana_raw)
        refs = parse_refer(iana_raw)
    except WhoisError as exc:
        refs = []
        result["error"] = str(exc)

    rir = refs[0] if refs else None
    if not rir:
        result["error"] = result.get("error") or "RIR referral not found"
        return result

    try:
        raw = await _query(rir, ip)
        result["servers"].append(rir)
        result["rir"] = rir
        result["raw"] = raw
        fields = parse_fields(raw)
        result["fields"] = fields
        result["netname"] = first(fields, "netname", "netname", "owner", "inetnum")
        result["range"] = first(fields, "inetnum", "netrange", "cidr")
        result["org"] = first(fields, "org-name", "orgname", "organization", "owner", "descr")
        result["country"] = first(fields, "country")
        result["org_id"] = first(fields, "organisation", "orgid")
        result["abuse_email"] = first(
            fields, "abuse-mailbox", "orgabuseemail", "abuse-email", "abuse-mailbox"
        )
        result["abuse_phone"] = first(fields, "orgabusephone", "abuse-phone", "phone")
        if not result["abuse_email"]:
            for value in fields.get("e-mail", []) + fields.get("email", []):
                if "abuse" in value.lower():
                    result["abuse_email"] = value
                    break
        result["status"] = all_values(fields, "status", "nettype", "type")
        result["mnt_by"] = all_values(fields, "mnt-by")
        result["created"] = first(fields, "created", "regdate", "registration-date")
        result["updated"] = first(fields, "last-modified", "updated", "changed")
        result["route"] = all_values(fields, "route", "route6")
        result["origin"] = all_values(fields, "origin", "origin-as")
    except WhoisError as exc:
        result["error"] = str(exc)
    return result


def domain_candidates(domain: str, refs: list[str]) -> list[str]:
    tld = domain.rsplit(".", 1)[-1]
    two_level = ".".join(domain.rsplit(".", 2)[-2:])
    preferred = [
        TLD_SERVERS.get(two_level),
        TLD_SERVERS.get(tld),
        f"whois.nic.{tld}",
        *refs,
    ]
    out: list[str] = []
    for server in preferred:
        if not server or server == IANA_WHOIS[0] or server in out:
            continue
        out.append(server)
    return out


async def whois_domain(domain: str) -> dict:
    result: dict = {"query": domain, "servers": [], "raw": "", "fields": {}}
    refs: list[str] = []
    try:
        iana_raw = await _query(IANA_WHOIS[0], domain)
        refs = parse_refer(iana_raw)
        result["servers"].append("whois.iana.org")
    except WhoisError as exc:
        result["error"] = str(exc)

    raw = ""
    used = ""
    not_found = False
    for server in domain_candidates(domain, refs):
        try:
            raw = await _query(server, domain)
        except WhoisError:
            continue
        lowered = raw.lower()
        if "no match" in lowered or "not found" in lowered or "no entries found" in lowered:
            not_found = True
            break
        used = server
        if raw.strip():
            break
    if not_found or not raw.strip():
        result["error"] = "Domain not found in registry" if not_found else "No WHOIS server responded"
        return result

    result["servers"].append(used)
    result["server"] = used
    result["raw"] = raw
    fields = parse_fields(raw)
    result["fields"] = fields

    registrar_server = first(fields, "registrar whois server")
    if registrar_server and (
        registrar_server == IANA_WHOIS[0]
        or registrar_server in REGISTRY_SERVERS
        or registrar_server == used
    ):
        registrar_server = None
    if registrar_server:
        try:
            detailed = await _query(registrar_server, domain)
            if detailed.strip():
                result["servers"].append(registrar_server)
                result["registrar_raw"] = detailed
                result["registrar_fields"] = parse_fields(detailed)
        except WhoisError:
            pass

    result["registrar"] = first(fields, "registrar", "sponsoring registrar")
    result["created"] = first(fields, "creation date", "created", "registered on", "created on")
    result["updated"] = first(fields, "updated date", "last updated", "last-modified")
    result["expires"] = first(fields, "registry expiry date", "expiry date", "expiration date", "paid-till")
    result["status"] = all_values(fields, "domain status", "status")
    result["nameservers"] = all_values(fields, "name server", "nserver", "nameserver")
    result["dnssec"] = first(fields, "dnssec")
    result["abuse_email"] = first(fields, "registrar abuse contact email")
    result["registrant"] = first(
        fields, "registrant organization", "registrant name", "registrant", "owner"
    )
    return result


async def whois_asn(asn: int) -> dict:
    result: dict = {"query": f"AS{asn}", "servers": [], "raw": "", "fields": {}}
    try:
        raw = await _query("whois.iana.org", f"AS{asn}")
        result["servers"].append("whois.iana.org")
        refs = parse_refer(raw)
    except WhoisError as exc:
        refs = []
        result["error"] = str(exc)
    if not refs:
        result["error"] = result.get("error") or "ASN referral not found"
        return result
    server = refs[0]
    try:
        raw = await _query(server, f"AS{asn}")
        result["servers"].append(server)
        result["server"] = server
        result["raw"] = raw
        fields = parse_fields(raw)
        result["fields"] = fields
        result["name"] = first(fields, "as-name", "asname", "aut-num")
        result["handle"] = first(fields, "ashandle", "aut-num")
        result["org"] = first(fields, "org-name", "orgname", "owner", "organization")
        result["org_id"] = first(fields, "orgid", "organisation")
        result["country"] = first(fields, "country")
        result["abuse_email"] = first(
            fields, "abuse-mailbox", "orgabuseemail", "abuse-email", "abuse-mailbox"
        )
        result["abuse_phone"] = first(fields, "orgabusephone", "abuse-phone", "phone")
        result["created"] = first(fields, "created", "regdate", "registration-date")
        result["updated"] = first(fields, "last-modified", "changed", "updated")
        result["status"] = all_values(fields, "status", "asstatus")
    except WhoisError as exc:
        result["error"] = str(exc)
    return result


async def whois_asn_cymru(asn: int) -> Optional[dict]:
    try:
        raw = await _query("whois.cymru.com", f" -v AS{asn}")
    except WhoisError:
        return None
    lines = [line for line in raw.splitlines() if "|" in line and not line.startswith("AS ")]
    if not lines:
        return None
    cols = [c.strip() for c in lines[0].split("|")]
    keys = ["asn", "country", "registry", "allocated", "as_name"]
    return dict(zip(keys, cols, strict=False))
