from __future__ import annotations

import html
import re
from typing import Any

MAX_LEN = 3800
TAG_RE = re.compile(r"<(/?)([a-zA-Z][a-zA-Z0-9-]*)[^>]*>")

KIND_LABEL = {"ip": "IP Address", "domain": "Domain", "asn": "Autonomous System"}
KIND_ICON = {"ip": "🌐", "domain": "🔗", "asn": "🛰"}

RISK_BADGE = {
    "clean": "🟢 clean",
    "low": "🟡 low",
    "medium": "🟠 medium",
    "high": "🔴 high",
}

SECTION_ICONS = {
    "overview": "🌐",
    "geo": "📍",
    "network": "🛰",
    "rdap": "📋",
    "whois": "📜",
    "threat": "🛡",
    "blacklists": "🧪",
    "abuse": "🚨",
    "registration": "📋",
    "nameservers": "🧭",
    "dns": "🌐",
    "hosting": "🛰",
    "tls": "🔐",
    "contacts": "🚨",
    "hygiene": "🩺",
    "routing": "🧭",
    "exposure": "🔎",
}


def esc(value: Any) -> str:
    return html.escape(str(value), quote=False)


def section_rows(result: dict, key: str) -> dict[str, str]:
    section = next((s for s in result.get("sections", []) if s.get("key") == key), None)
    return {str(label): str(value) for label, value in (section or {}).get("rows", [])}


def _cut_point(text: str, limit: int) -> int:
    """Pick a cut index within ``limit`` that does not split a tag or entity."""
    limit = min(limit, len(text))
    cut = text.rfind("\n", 0, limit)
    if cut < limit // 2:
        cut = limit
    open_tag = text.rfind("<", 0, cut)
    if open_tag > text.rfind(">", 0, cut):
        cut = open_tag
    amp = text.rfind("&", 0, cut)
    if amp != -1 and ";" not in text[amp:cut]:
        cut = amp
    return max(cut, 1)


def _open_tags(piece: str) -> list[str]:
    stack: list[str] = []
    for match in TAG_RE.finditer(piece):
        name = match.group(2).lower()
        if match.group(1):
            if name in stack:
                while stack and stack.pop() != name:
                    pass
        else:
            stack.append(name)
    return stack


def _split_html(text: str, limit: int = MAX_LEN) -> tuple[str, str]:
    """Split ``text`` into a balanced HTML piece and a remainder, reopening tags in the rest."""
    if len(text) <= limit:
        return text, ""
    cut = _cut_point(text, limit)
    for _ in range(8):
        if cut <= 0:
            break
        piece = text[:cut]
        stack = _open_tags(piece)
        closing = "".join(f"</{name}>" for name in reversed(stack))
        if len(piece) + len(closing) <= limit:
            rest = "".join(f"<{name}>" for name in stack) + text[cut:]
            return piece + closing, rest
        cut = _cut_point(text, cut - 1)
    return text[:limit], text[limit:]


def clip(text: str, limit: int = MAX_LEN) -> str:
    """Trim to ``limit`` without splitting a line, HTML tag or entity."""
    if len(text) <= limit:
        return text
    piece, _ = _split_html(text, limit)
    return piece.rstrip()


def _code(value: str) -> str:
    value = str(value)
    if len(value) > 240:
        value = value[:239] + "…"
    return f"<code>{esc(value)}</code>"


def _meta(result: dict) -> str:
    meta = [KIND_LABEL.get(result.get("kind", "ip"), "Target")]
    if result.get("verdict"):
        meta.append(f"risk {result.get('risk', 0)}/100")
    meta.append(f"{result.get('elapsed_ms', 0)} ms")
    meta.append(f"{len(result.get('sections', []))} datasets")
    return " · ".join(meta)


def header(result: dict) -> str:
    kind = result.get("kind", "ip")
    icon = KIND_ICON.get(kind, "🔎")
    badge = RISK_BADGE.get(result.get("verdict") or "")
    lines = [
        f"{icon} <b>{esc(result.get('target'))}</b>",
        f"<i>{esc(_meta(result))}{' · ' + badge if badge else ''}</i>",
    ]
    for warning in (result.get("warnings") or [])[:2]:
        lines.append(f"⚠️ <i>{esc(warning)}</i>")
    return "\n".join(lines)


def render_section(section: dict, compact: bool = False) -> str:
    rows = section.get("rows") or []
    if not rows:
        return ""
    icon = section.get("icon") or SECTION_ICONS.get(section.get("key", ""), "•")
    lines = [f"{icon} <b>{esc(section['title'])}</b>"]
    for label, value in rows:
        if compact and len(lines) > 7:
            break
        lines.append(f"  ├ {esc(label)}: {_code(value)}")
    if len(lines) > 1:
        lines[-1] = lines[-1].replace("├", "└", 1)
    for note in (section.get("notes") or [])[:1]:
        if note:
            lines.append(f"  <i>{esc(note[:220])}</i>")
    return "\n".join(lines)


def render_summary(result: dict, max_sections: int = 3) -> str:
    parts = [header(result)]
    sections = [s for s in result.get("sections", []) if s.get("rows")]
    priority = ("overview", "threat", "geo", "registration", "hygiene", "tls", "dns", "routing", "exposure")

    def rank(item: tuple[int, dict]) -> tuple[int, int]:
        key = item[1].get("key")
        return (priority.index(key) if key in priority else len(priority), item[0])

    ordered = sorted(enumerate(sections), key=rank)
    for _, section in ordered[:max_sections]:
        block = render_section(section, compact=True)
        if block:
            parts.append(block)
    hidden = len(sections) - max_sections
    if hidden > 0:
        parts.append(f"<i>+{hidden} bagian lain tersedia lewat tombol di bawah.</i>")
    sources = result.get("sources") or []
    if sources:
        parts.append(f"<i>Sumber: {esc(', '.join(sources[:8]))}</i>")
    text = "\n\n".join(parts)
    return clip(text)


def render_section_detail(result: dict, key: str) -> str:
    section = next((s for s in result.get("sections", []) if s.get("key") == key), None)
    if not section:
        return "Bagian tidak ditemukan."
    body = render_section(section)
    text = f"{header(result)}\n\n{body}" if body else header(result)
    return clip(text)


def render_full(result: dict) -> list[str]:
    blocks: list[str] = [header(result)]
    for section in result.get("sections", []):
        block = render_section(section)
        if block:
            blocks.append(block)
    sources = result.get("sources") or []
    if sources:
        blocks.append(f"<i>Sumber: {esc(', '.join(sources))}</i>")
    chunks: list[str] = []
    current = ""
    for block in blocks:
        candidate = f"{current}\n\n{block}" if current else block
        if len(candidate) <= MAX_LEN:
            current = candidate
            continue
        if current:
            chunks.append(current)
            current = ""
        while len(block) > MAX_LEN:
            piece, block = _split_html(block, MAX_LEN)
            chunks.append(piece)
            block = block.lstrip("\n")
        current = block
    if current:
        chunks.append(current)
    return chunks or [clip("\n\n".join(blocks))]


def render_compare(rows: list[tuple[str, str, str, str]]) -> str:
    """rows: (label, a_value, b_value, delta)."""
    if not rows:
        return "<i>Tidak ada perbedaan menonjol antar kedua target.</i>"
    lines = ["⚖️ <b>Perbandingan target</b>"]
    for label, a_value, b_value, delta in rows:
        marker = "sama" if not delta else delta
        block = (
            f"  ├ <b>{esc(label)}</b> [{esc(marker)}]\n"
            f"  │ A: {_code(a_value)}\n"
            f"  │ B: {_code(b_value)}"
        )
        if len("\n".join(lines)) + len(block) + 1 > MAX_LEN:
            break
        lines.append(block)
    if len(lines) > 1:
        lines[-1] = lines[-1].replace("├", "└", 1)
    return "\n".join(lines)
