from __future__ import annotations

import asyncio
from typing import Any

IPWHOIS_URL = "https://ipwho.is/{ip}"
IPAPI_URL = "https://api.ipapi.is/"
IPINFO_URL = "https://ipinfo.io/{ip}/json"
IPAPI_CO_URL = "https://ipapi.co/{ip}/json/"
IPAPI_FREE_URL = (
    "http://ip-api.com/json/{ip}"
    "?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting"
)
SHODAN_INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
RIPE_ANNOUNCED = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"
RIPE_OVERVIEW = "https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}"
RIPE_NEIGHBOURS = "https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{asn}"


def _asn_from_text(text: str | None) -> int | None:
    if not text:
        return None
    token = str(text).strip().split(" ", 1)[0].upper()
    if token.startswith("AS") and token[2:].isdigit():
        return int(token[2:])
    return None


async def ip_intel(http, ip: str) -> dict[str, Any]:
    whois, ipapiis, ipinfo, ipapico, ipapifree = await asyncio.gather(
        http.get_json(IPWHOIS_URL.format(ip=ip)),
        http.get_json(IPAPI_URL, params={"q": ip}),
        http.get_json(IPINFO_URL.format(ip=ip)),
        http.get_json(IPAPI_CO_URL.format(ip=ip)),
        http.get_json(IPAPI_FREE_URL.format(ip=ip)),
        return_exceptions=True,
    )

    def ok(x) -> dict:
        return x if isinstance(x, dict) and not x.get("error") and x.get("status") != "fail" else {}

    w, a, i, c = ok(whois), ok(ipapiis), ok(ipinfo), ok(ipapico)
    f = ok(ipapifree)
    connection = w.get("connection") or {}
    tz = w.get("timezone") or {}

    loc = str(i.get("loc") or "").split(",")
    lat = lon = None
    try:
        if len(loc) == 2 and loc[0] and loc[1]:
            lat, lon = float(loc[0]), float(loc[1])
    except ValueError:
        lat = lon = None
    if lat is None and f.get("lat") is not None:
        lat, lon = f.get("lat"), f.get("lon")
    if lat is None and isinstance(a.get("lat"), (int, float)):
        lat, lon = a.get("lat"), a.get("lon")

    org = i.get("org") or ""
    asn_from_ipinfo = _asn_from_text(org)
    asn = connection.get("asn") or _asn_from_text(a.get("asn")) or _asn_from_text(f.get("as")) or asn_from_ipinfo

    def first(*values: Any) -> Any:
        for value in values:
            if value not in (None, "", [], {}):
                return value
        return None

    merged: dict[str, Any] = {
        "ip": first(w.get("ip"), i.get("ip"), a.get("ip")) or ip,
        "type": first(w.get("type"), "IPv6" if ":" in ip else "IPv4"),
        "continent": first(w.get("continent"), w.get("continent_code")),
        "country": first(w.get("country"), i.get("country"), c.get("country_name"), f.get("country")),
        "country_code": first(w.get("country_code"), i.get("country"), c.get("country_code"), f.get("countryCode")),
        "region": first(w.get("region"), i.get("region"), c.get("region"), f.get("regionName")),
        "city": first(w.get("city"), i.get("city"), c.get("city"), f.get("city")),
        "postal": first(w.get("postal"), i.get("postal"), c.get("postal")),
        "lat": lat,
        "lon": lon,
        "timezone": first(tz.get("id"), i.get("timezone"), f.get("timezone")),
        "utc": first(tz.get("utc"), c.get("timezone"), f.get("timezone")),
        "calling_code": first(w.get("calling_code"), c.get("country_calling_code")),
        "capital": first(w.get("capital"), c.get("country_capital")),
        "borders": w.get("borders"),
        "flag": (w.get("flag") or {}).get("emoji"),
        "flag_img": (w.get("flag") or {}).get("img"),
        "asn": asn,
        "isp": first(connection.get("isp"), c.get("org"), f.get("isp")),
        "org": first(connection.get("org"), a.get("company"), f.get("org"), org),
        "as_domain": first(connection.get("domain"), c.get("asn")),
        "as_name": first(
            c.get("asname"), f.get("asname"), (org.split(" ", 1)[1] if asn_from_ipinfo and " " in org else None)
        ),
        "hostname": first(a.get("hostname"), i.get("hostname"), f.get("reverse")),
        "anycast": i.get("anycast"),
        "is_eu": first(w.get("is_eu"), a.get("is_eu")),
        "currency": first(c.get("currency"), w.get("currency")),
        "hosting": first(a.get("hosting"), f.get("hosting"), c.get("hosting")),
        "proxy": first(a.get("proxy"), f.get("proxy"), c.get("proxy")),
        "mobile": first(a.get("mobile"), f.get("mobile"), c.get("mobile")),
        "proxy_free": f.get("proxy"),
        "hosting_free": f.get("hosting"),
        "mobile_free": f.get("mobile"),
        "ipapi_is": a if a.get("ip") else {},
        "ipapi_free": f,
        "sources": [
            name
            for name, payload in (
                ("ipwho.is", w),
                ("ipapi.is", a),
                ("ipinfo.io", i),
                ("ipapi.co", c),
                ("ip-api.com", f),
            )
            if payload
        ],
    }
    return merged


async def internetdb(http, ip: str) -> dict[str, Any]:
    """Shodan InternetDB (free, no key): open ports, tags, hostnames and known vulns."""
    data = await http.get_json(SHODAN_INTERNETDB_URL.format(ip=ip))
    if not isinstance(data, dict) or not data.get("ip"):
        return {}
    return {
        "ports": [int(p) for p in data.get("ports") or [] if str(p).isdigit()],
        "hostnames": list(data.get("hostnames") or [])[:12],
        "cpes": list(data.get("cpes") or [])[:12],
        "tags": list(data.get("tags") or [])[:12],
        "vulns": list(data.get("vulns") or [])[:20],
    }


async def asn_intel(http, asn: int) -> dict[str, Any]:
    overview, prefixes, neighbours = await asyncio.gather(
        http.get_json(RIPE_OVERVIEW.format(asn=asn)),
        http.get_json(RIPE_ANNOUNCED.format(asn=asn)),
        http.get_json(RIPE_NEIGHBOURS.format(asn=asn)),
        return_exceptions=True,
    )

    def data(x) -> dict:
        if isinstance(x, dict) and x.get("status") == "ok":
            return x.get("data") or {}
        return {}

    ov = data(overview)
    pf = data(prefixes)
    nb = data(neighbours)
    prefix_list = [p.get("prefix") for p in pf.get("prefixes", []) if p.get("prefix")]
    v4 = [p for p in prefix_list if ":" not in p]
    v6 = [p for p in prefix_list if ":" in p]
    return {
        "asn": asn,
        "holder": ov.get("holder"),
        "announced": ov.get("announced"),
        "block": (ov.get("block") or {}).get("desc"),
        "prefix_count": len(prefix_list),
        "prefixes": prefix_list,
        "ipv4_prefix_count": len(v4),
        "ipv6_prefix_count": len(v6),
        "neighbours": nb.get("neighbours", []),
        "neighbour_count": len(nb.get("neighbours", [])),
    }
