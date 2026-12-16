from __future__ import annotations

from typing import Any

RDAP_BASE = "https://rdap.org"


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _roles(entity: dict) -> list[str]:
    return [str(r).lower() for r in _as_list(entity.get("roles"))]


def _vcard(entity: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    public_ids = entity.get("publicIds")
    if isinstance(public_ids, list):
        out["publicIds"] = public_ids
    card = entity.get("vcardArray")
    if not isinstance(card, list) or len(card) < 2:
        return out
    for item in _as_list(card[1]):
        if not isinstance(item, list) or len(item) < 4:
            continue
        name, _params, _type, value = item[0], item[1], item[2], item[3]
        if name == "adr" and isinstance(value, list):
            out["address"] = "\n".join(str(x) for x in value if x)
        elif name == "tel":
            out["phone"] = str(value).replace("tel:", "")
        elif name in ("fn", "org", "email", "title"):
            out[name] = str(value)
    return out


def _walk_entities(entities: Any, depth: int = 0) -> list[dict]:
    out: list[dict] = []
    for entity in _as_list(entities):
        if not isinstance(entity, dict):
            continue
        info = _vcard(entity)
        info["roles"] = _as_list(entity.get("roles"))
        info["handle"] = entity.get("handle")
        if info.get("fn") or info.get("org") or info.get("email"):
            out.append(info)
        out.extend(_walk_entities(entity.get("entities"), depth + 1))
    return out


def _events(events: Any) -> dict[str, str]:
    return {
        str(e.get("eventAction", "?")): str(e.get("eventDate", ""))
        for e in _as_list(events)
        if isinstance(e, dict)
    }


def _remarks(remarks: Any, limit: int = 400) -> str:
    chunks: list[str] = []
    for remark in _as_list(remarks):
        if not isinstance(remark, dict):
            continue
        description = remark.get("description")
        if isinstance(description, list):
            text = " ".join(str(part) for part in description)
        elif description:
            text = str(description)
        else:
            text = ""
        if text:
            chunks.append(text)
    joined = " ".join(chunks)
    return joined[:limit].strip()


def _entity_with_role(entities: list[dict], role: str) -> dict:
    return next((e for e in entities if role in _roles(e)), {})


def _nameservers(data: dict) -> list[str]:
    return [
        str(ns["ldhName"])
        for ns in _as_list(data.get("nameservers"))
        if isinstance(ns, dict) and ns.get("ldhName")
    ]


def _cidrs(data: dict) -> list[str]:
    out: list[str] = []
    for item in _as_list(data.get("cidr0_cidrs")):
        if not isinstance(item, dict):
            continue
        prefix = item.get("v4prefix") or item.get("v6prefix")
        length = item.get("length")
        if prefix and length is not None:
            out.append(f"{prefix}/{length}")
    return out


def normalize_ip_rdap(data: Any) -> dict:
    if not isinstance(data, dict) or data.get("errorCode"):
        return {"error": (data.get("errorCode") if isinstance(data, dict) else None) or "invalid response"}
    entities = _walk_entities(data.get("entities"))
    return {
        "handle": data.get("handle"),
        "name": data.get("name"),
        "type": data.get("type"),
        "start": data.get("startAddress"),
        "end": data.get("endAddress"),
        "ip_version": data.get("ipVersion"),
        "country": data.get("country"),
        "parent": data.get("parentHandle"),
        "status": _as_list(data.get("status")),
        "events": _events(data.get("events")),
        "remarks": _remarks(data.get("remarks")),
        "port43": data.get("port43"),
        "abuse": _entity_with_role(entities, "abuse"),
        "registrar": _entity_with_role(entities, "registrar"),
        "tech": _entity_with_role(entities, "technical"),
        "admin": _entity_with_role(entities, "administrative"),
        "entities": entities[:12],
        "cidrs": _cidrs(data),
    }


def normalize_domain_rdap(data: Any) -> dict:
    if not isinstance(data, dict) or data.get("errorCode"):
        return {"error": (data.get("errorCode") if isinstance(data, dict) else None) or "invalid response"}
    entities = _walk_entities(data.get("entities"))
    return {
        "handle": data.get("handle"),
        "ldh": data.get("ldhName"),
        "unicode": data.get("unicodeName"),
        "status": _as_list(data.get("status")),
        "events": _events(data.get("events")),
        "nameservers": _nameservers(data),
        "secure_dns": _as_dict(data.get("secureDNS")).get("delegationSigned"),
        "registrar": _entity_with_role(entities, "registrar"),
        "abuse": _entity_with_role(entities, "abuse"),
        "registrant": _entity_with_role(entities, "registrant"),
        "entities": entities[:12],
        "remarks": _remarks(data.get("remarks")),
    }


def normalize_asn_rdap(data: Any) -> dict:
    if not isinstance(data, dict) or data.get("errorCode"):
        return {"error": (data.get("errorCode") if isinstance(data, dict) else None) or "invalid response"}
    entities = _walk_entities(data.get("entities"))
    return {
        "handle": data.get("handle"),
        "name": data.get("name"),
        "start": data.get("startAutnum"),
        "end": data.get("endAutnum"),
        "status": _as_list(data.get("status")),
        "events": _events(data.get("events")),
        "entities": entities[:8],
    }


async def fetch_ip(http, ip: str) -> dict:
    data = await http.get_json(
        f"{RDAP_BASE}/ip/{ip}", headers={"Accept": "application/rdap+json"}
    )
    return normalize_ip_rdap(data or {})


async def fetch_domain(http, domain: str) -> dict:
    data = await http.get_json(
        f"{RDAP_BASE}/domain/{domain}", headers={"Accept": "application/rdap+json"}
    )
    return normalize_domain_rdap(data or {})


async def fetch_asn(http, asn: int) -> dict:
    data = await http.get_json(
        f"{RDAP_BASE}/autnum/{asn}", headers={"Accept": "application/rdap+json"}
    )
    return normalize_asn_rdap(data or {})
