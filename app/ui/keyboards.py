from __future__ import annotations

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from aiogram.utils.keyboard import InlineKeyboardBuilder

from app.ui.callbacks import ScanCB, SectionCB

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


def section_value(result: dict, key: str, label: str, sep: str = ",") -> list[str]:
    section = next((s for s in result.get("sections", []) if s.get("key") == key), None)
    for row_label, value in (section or {}).get("rows", []):
        if row_label == label:
            return [part.strip() for part in str(value).split(sep) if part.strip()]
    return []


def main_menu(is_admin: bool = False) -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    kb.button(text="🔎 Scan IP / Domain / ASN", callback_data=ScanCB(action="ask"))
    kb.button(text="🌍 IP Saya", callback_data=ScanCB(action="myip"))
    kb.button(text="🧪 Contoh Target", callback_data=ScanCB(action="samples"))
    kb.button(text="🕘 Riwayat", callback_data=ScanCB(action="history"))
    kb.button(text="📚 Bantuan", callback_data=ScanCB(action="help"))
    if is_admin:
        kb.button(text="📊 Statistik", callback_data=ScanCB(action="stats"))
    kb.adjust(1, 2, 2, 1, 1)
    return kb.as_markup()


def back_menu() -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    kb.button(text="⬅️ Menu Utama", callback_data=ScanCB(action="home"))
    return kb.as_markup()


def cancel_menu() -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    kb.button(text="✖️ Batal", callback_data=ScanCB(action="home"))
    return kb.as_markup()


def samples_menu(session) -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    for target in ("8.8.8.8", "1.1.1.1", "google.com", "github.com", "AS15169", "AS13335"):
        token = session.put_target(target)
        kb.button(text=target, callback_data=ScanCB(action="run", value=token))
    kb.button(text="⬅️ Kembali", callback_data=ScanCB(action="home"))
    kb.adjust(2, 2, 2, 1)
    return kb.as_markup()


def result_menu(
    result: dict,
    token: str,
    expanded: bool = False,
    recent: list[tuple[str, str]] | None = None,
    session=None,
) -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    sections = [s for s in result.get("sections", []) if s.get("rows")]
    if not expanded:
        for section in sections:
            icon = section.get("icon") or SECTION_ICONS.get(section["key"], "•")
            kb.button(
                text=f"{icon} {section['title']} ({len(section['rows'])})",
                callback_data=SectionCB(action="open", key=section["key"], value=token),
            )
        cols = 2 if len(sections) > 3 else 1
        kb.adjust(*([cols] * ((len(sections) + cols - 1) // cols)))
        kb.row(
            InlineKeyboardButton(
                text="📄 Tampilkan Semua",
                callback_data=SectionCB(action="all", key="", value=token).pack(),
            )
        )
    else:
        kb.row(
            InlineKeyboardButton(
                text="🧭 Pilih Bagian",
                callback_data=SectionCB(action="menu", key="", value=token).pack(),
            )
        )

    kind = result.get("kind", "ip")
    if kind == "ip":
        kb.row(
            InlineKeyboardButton(text="📡 Prefix Terdekat", callback_data=ScanCB(action="prefix", value=token).pack()),
            InlineKeyboardButton(text="🔄 Refresh", callback_data=ScanCB(action="refresh", value=token).pack()),
        )
        asn = result.get("asn")
        if asn:
            kb.row(
                InlineKeyboardButton(
                    text=f"🛰 Scan AS{asn}",
                    callback_data=ScanCB(action="asnscan", value=f"AS{asn}").pack(),
                )
            )
    elif kind == "domain":
        kb.row(
            InlineKeyboardButton(text="🔄 Refresh", callback_data=ScanCB(action="refresh", value=token).pack()),
        )
        if result.get("asn"):
            kb.row(
                InlineKeyboardButton(
                    text=f"🛰 Scan AS{result['asn']}",
                    callback_data=ScanCB(action="asnscan", value=f"AS{result['asn']}").pack(),
                )
            )
        if session is not None:
            for host in section_value(result, "hosting", "Resolved IPs", ",")[:2]:
                kb.row(
                    InlineKeyboardButton(
                        text=f"🌐 Scan IP {host}",
                        callback_data=ScanCB(action="run", value=session.put_target(host)).pack(),
                    )
                )
    else:
        sample = section_value(result, "routing", "Sample prefixes", ",")
        host = sample[0].strip().split("/")[0] if sample else ""
        if host and session is not None:
            kb.row(
                InlineKeyboardButton(
                    text=f"🔎 Scan {host}",
                    callback_data=ScanCB(action="run", value=session.put_target(host)).pack(),
                )
            )
        kb.row(InlineKeyboardButton(text="🔄 Refresh", callback_data=ScanCB(action="refresh", value=token).pack()))

    kb.row(
        InlineKeyboardButton(
            text="📋 Salin JSON", callback_data=SectionCB(action="json", key="", value=token).pack()
        ),
        InlineKeyboardButton(
            text="💾 Ekspor TXT", callback_data=SectionCB(action="export", key="", value=token).pack()
        ),
    )
    if recent:
        kb.row(
            InlineKeyboardButton(
                text="⚖️ Bandingkan",
                callback_data=ScanCB(action="compare_ask", value=token).pack(),
            ),
        )
    kb.row(
        InlineKeyboardButton(text="🕘 Riwayat", callback_data=ScanCB(action="history").pack()),
        InlineKeyboardButton(text="🏠 Menu", callback_data=ScanCB(action="home").pack()),
    )
    return kb.as_markup()


def history_menu(recent: list[tuple[str, str]]) -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    for token, target in recent:
        kb.button(text=f"🔎 {target}", callback_data=ScanCB(action="run", value=token))
    kb.button(text="⬅️ Menu", callback_data=ScanCB(action="home"))
    kb.adjust(1)
    return kb.as_markup()


def prefix_menu(base_token: str, hosts: list[str], session) -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    for ip in hosts:
        label = f"• {ip}"
        kb.button(text=label, callback_data=ScanCB(action="run", value=session.put_target(ip)))
    kb.adjust(2)
    if session.get_result(base_token) is not None:
        back = SectionCB(action="menu", key="", value=base_token)
    else:
        back = ScanCB(action="run", value=base_token)
    kb.row(InlineKeyboardButton(text="⬅️ Kembali", callback_data=back.pack()))
    return kb.as_markup()


def compare_choice_menu(current_token: str, recent: list[tuple[str, str]]) -> InlineKeyboardMarkup:
    kb = InlineKeyboardBuilder()
    for token, target in recent:
        if token == current_token:
            continue
        kb.button(
            text=f"⚖️ Bandingkan dengan {target}",
            callback_data=ScanCB(action="compare", value=f"{current_token}_{token}"),
        )
    kb.button(text="⬅️ Kembali", callback_data=SectionCB(action="menu", key="", value=current_token))
    kb.adjust(1)
    return kb.as_markup()
