from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import logging
import time
from typing import Optional

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, CommandStart
from aiogram.types import BufferedInputFile, CallbackQuery, ErrorEvent, Message
from aiogram.utils.text_decorations import html_decoration

from app.config import settings
from app.core.compare import compare_header, compare_results
from app.core.state import limiter, sessions, stats
from app.services import scanner
from app.services.netutils import (
    chunk_text,
    clean_target,
    nearest_hosts,
    parse_asn,
    parse_ip,
    target_kind,
)
from app.services.scanner import raw_export
from app.ui import keyboards
from app.ui.callbacks import ScanCB, SectionCB
from app.ui.render import render_compare, render_full, render_section_detail, render_summary

router = Router()

BOT_COMMANDS = [
    ("start", "Menu utama"),
    ("scan", "Scan IP, domain, atau ASN"),
    ("ip", "Deteksi IP publik saya"),
    ("id", "Tampilkan user/chat ID"),
    ("help", "Bantuan"),
]

ABOUT_TEXT = (
    "🛰 <b>IP INTEL</b>\n"
    "<i>WHOIS · RDAP · Geo · ASN · DNS · TLS · Threat intel</i>\n\n"
    "Bot intelijen jaringan dengan navigasi penuh lewat tombol.\n"
    "Kirim IP, domain, atau ASN — hasilnya dirangkum per bagian.\n\n"
    "<b>Data yang diambil</b>\n"
    "• Registry RDAP + legacy WHOIS (IANA → RIR)\n"
    "• Geolocation 4 sumber\n"
    "• ASN, prefix & routing\n"
    "• Reverse DNS + FCrDNS\n"
    "• DNSBL, Tor exit list, proxy/hosting\n"
    "• Sertifikat TLS & header HTTP\n\n"
    "Tekan tombol di bawah untuk mulai."
)

HELP_TEXT = (
    "📚 <b>Bantuan</b>\n\n"
    "<b>Format target</b>\n"
    "• IPv4/IPv6: <code>8.8.8.8</code>, <code>2001:4860:4860::8888</code>\n"
    "• Domain: <code>google.com</code>, <code>example.id</code>\n"
    "• ASN: <code>AS15169</code> atau <code>15169</code>\n"
    "• URL juga diterima, otomatis diambil host-nya\n\n"
    "<b>Perintah</b>\n"
    "/start — menu utama\n"
    "/scan &lt;target&gt; — langsung scan, mis. <code>/scan 8.8.8.8</code>\n"
    "/ip — deteksi IP publik kamu\n"
    "/id — tampilkan user &amp; chat ID\n"
    "/help — bantuan ini\n\n"
    "<b>Tips</b>\n"
    "• Tombol bagian membuka detail per dataset\n"
    "• “Tampilkan Semua” mengirim seluruh laporan\n"
    "• “Salin JSON” mengirim data mentah terstruktur\n"
    "• “Ekspor TXT” mengirim laporan sebagai file teks\n"
    "• “Prefix Terdekat” memindai host di sekitar IP (IPv4 /24, IPv6 /64)\n"
    "• “Refresh” membuang cache lalu scan ulang\n"
    "• “Riwayat” membuka hasil scan sebelumnya, “Bandingkan” membandingkan dua hasil\n"
    "• Tombol “Scan AS{n}” lanjut ke data penyedia jaringan"
)


_inflight: dict[int, asyncio.Lock] = {}


def _user_lock(user_id: int) -> asyncio.Lock:
    lock = _inflight.get(user_id)
    if lock is None:
        if len(_inflight) > 5000:
            for uid in [uid for uid, item in _inflight.items() if not item.locked()]:
                _inflight.pop(uid, None)
        lock = asyncio.Lock()
        _inflight[user_id] = lock
    return lock


def _is_admin(user_id: int) -> bool:
    return user_id in settings.admin_ids


def _menu(user_id: int):
    return keyboards.main_menu(_is_admin(user_id))


@router.message(CommandStart())
async def cmd_start(message: Message) -> None:
    name = html_decoration.quote(message.from_user.first_name or "there")
    await message.answer(f"👋 Halo <b>{name}</b>.\n\n{ABOUT_TEXT}", reply_markup=_menu(message.from_user.id))


@router.message(Command("help"))
async def cmd_help(message: Message) -> None:
    await message.answer(HELP_TEXT, reply_markup=keyboards.back_menu())


@router.message(Command("scan"))
async def cmd_scan(message: Message) -> None:
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) > 1 and parts[1].strip():
        await _handle_target(message, parts[1])
        return
    await message.answer(
        "🔎 <b>Scan target</b>\n\nKirim IP, domain, atau ASN.\n"
        "Contoh: <code>8.8.8.8</code> · <code>google.com</code> · <code>AS15169</code>\n"
        "Atau: <code>/scan google.com</code>",
        reply_markup=keyboards.cancel_menu(),
    )


@router.message(Command("ip"))
async def cmd_ip(message: Message) -> None:
    allowed, retry = limiter.allow(message.from_user.id)
    if not allowed:
        await message.answer(f"⏳ Terlalu banyak permintaan. Coba lagi dalam {retry} detik.")
        return
    status = await message.answer("🌍 <i>Mendeteksi IP publik…</i>")
    ip = await _fetch_my_ip()
    if not ip:
        await status.edit_text("❌ Tidak bisa mendeteksi IP publik.", reply_markup=_menu(message.from_user.id))
        return
    await _deliver(status, ip, message.from_user.id)


@router.message(Command("id"))
async def cmd_id(message: Message) -> None:
    await message.answer(
        f"🆔 User ID: <code>{message.from_user.id}</code>\n"
        f"Chat ID: <code>{message.chat.id}</code>",
        reply_markup=keyboards.back_menu(),
    )


@router.callback_query(ScanCB.filter(F.action == "home"))
async def cb_home(query: CallbackQuery) -> None:
    await query.answer()
    await _safe_edit(query, ABOUT_TEXT, _menu(query.from_user.id))


@router.callback_query(ScanCB.filter(F.action == "help"))
async def cb_help(query: CallbackQuery) -> None:
    await query.answer()
    await _safe_edit(query, HELP_TEXT, keyboards.back_menu())


@router.callback_query(ScanCB.filter(F.action == "ask"))
async def cb_ask(query: CallbackQuery) -> None:
    await query.answer()
    await _safe_edit(
        query,
        "🔎 <b>Kirim target</b>\n\nIP, domain, atau ASN. Contoh: <code>1.1.1.1</code>",
        keyboards.cancel_menu(),
    )


@router.callback_query(ScanCB.filter(F.action == "samples"))
async def cb_samples(query: CallbackQuery) -> None:
    await query.answer()
    session = sessions.get(query.from_user.id)
    await _safe_edit(
        query,
        "🧪 <b>Contoh target</b>\n\nPilih salah satu untuk langsung scan.",
        keyboards.samples_menu(session),
    )


@router.callback_query(ScanCB.filter(F.action == "myip"))
async def cb_myip(query: CallbackQuery) -> None:
    if not limiter.allow(query.from_user.id)[0]:
        await query.answer("Terlalu banyak permintaan. Tunggu sebentar.", show_alert=True)
        return
    await query.answer("Mendeteksi IP publik…")
    ip = await _fetch_my_ip()
    if not ip:
        await _safe_edit(query, "❌ Tidak bisa mendeteksi IP publik.", keyboards.back_menu())
        return
    await _run_and_show(query, ip)


async def _fetch_my_ip() -> Optional[str]:
    http = _get_http()
    for url in ("https://api.ipify.org?format=json", "https://ipwho.is/"):
        data = await http.get_json(url)
        ip = data.get("ip") if isinstance(data, dict) else None
        if ip and parse_ip(ip):
            return ip
    return None


@router.callback_query(ScanCB.filter(F.action == "prefix"))
async def cb_prefix(query: CallbackQuery, callback_data: ScanCB) -> None:
    session = sessions.get(query.from_user.id)
    target = session.get_target(callback_data.value)
    ip = parse_ip(target or "")
    if not ip:
        await query.answer("Prefix hanya tersedia untuk alamat IP.", show_alert=True)
        return
    net, hosts = nearest_hosts(str(ip), limit=24)
    await query.answer()
    total = "besar" if ip.version == 6 else str(max(net and ipaddress.ip_network(net).num_addresses - 2, 0))
    family = "IPv4 /24" if ip.version == 4 else "IPv6 /64"
    await _safe_edit(
        query,
        f"📡 <b>Prefix {net}</b>\n\nPilih host terdekat untuk scan cepat "
        f"({family} · menampilkan {len(hosts)} dari {total} host).",
        keyboards.prefix_menu(callback_data.value, hosts, session),
    )


@router.callback_query(ScanCB.filter(F.action == "asnscan"))
async def cb_asnscan(query: CallbackQuery, callback_data: ScanCB) -> None:
    if not limiter.allow(query.from_user.id)[0]:
        await query.answer("Terlalu banyak permintaan. Tunggu sebentar.", show_alert=True)
        return
    asn = parse_asn(callback_data.value)
    if not asn:
        await query.answer("ASN tidak valid.", show_alert=True)
        return
    await query.answer("Scan ASN…")
    await _run_and_show(query, f"AS{asn}")


@router.callback_query(ScanCB.filter(F.action == "compare_ask"))
async def cb_compare_ask(query: CallbackQuery, callback_data: ScanCB) -> None:
    session = sessions.get(query.from_user.id)
    current = session.get_result(callback_data.value)
    if not current:
        await query.answer("Hasil kedaluwarsa, scan ulang.", show_alert=True)
        return
    recent = [
        (token, target)
        for token, target in session.recent_results(exclude=callback_data.value)
        if session.get_result(token)
    ]
    await query.answer()
    if not recent:
        await _safe_edit(
            query,
            "⚖️ <b>Bandingkan</b>\n\nBelum ada hasil lain untuk dibandingkan. Scan target lain dulu.",
            keyboards.back_menu(),
        )
        return
    await _safe_edit(
        query,
        f"⚖️ <b>Bandingkan</b> <code>{html.escape(current['target'])}</code>\n\nPilih target pembanding:",
        keyboards.compare_choice_menu(callback_data.value, recent),
    )


@router.callback_query(ScanCB.filter(F.action == "compare"))
async def cb_compare(query: CallbackQuery, callback_data: ScanCB) -> None:
    session = sessions.get(query.from_user.id)
    left_token, _, right_token = callback_data.value.partition("_")
    left = session.get_result(left_token)
    right = session.get_result(right_token)
    if not left or not right:
        await query.answer("Hasil pembanding kedaluwarsa, scan ulang.", show_alert=True)
        return
    await query.answer()
    rows = compare_results(left, right)
    text = compare_header(left, right) + "\n\n" + render_compare(rows)
    await _safe_edit(query, text, keyboards.result_menu(left, left_token, session=session))


@router.callback_query(ScanCB.filter(F.action == "history"))
async def cb_history(query: CallbackQuery) -> None:
    session = sessions.get(query.from_user.id)
    recent = [(token, target) for token, target in session.recent_results() if session.get_result(token)]
    await query.answer()
    if not recent:
        await _safe_edit(
            query,
            "🕘 <b>Riwayat</b>\n\nBelum ada hasil scan di sesi ini.",
            keyboards.back_menu(),
        )
        return
    lines = ["🕘 <b>Riwayat scan (sesi ini)</b>", ""]
    for index, (_, target) in enumerate(recent, start=1):
        lines.append(f"{index}. <code>{html.escape(target)}</code>")
    await _safe_edit(
        query,
        "\n".join(lines) + "\n\n<i>Ketuk salah satu untuk membuka hasilnya.</i>",
        keyboards.history_menu(recent),
    )


@router.callback_query(ScanCB.filter(F.action == "run"))
async def cb_run(query: CallbackQuery, callback_data: ScanCB) -> None:
    if not limiter.allow(query.from_user.id)[0]:
        retry = limiter.retry_after(query.from_user.id)
        await query.answer(f"Terlalu banyak permintaan. Tunggu {retry} detik.", show_alert=True)
        return
    session = sessions.get(query.from_user.id)
    target = session.get_target(callback_data.value)
    if not target:
        await query.answer("Sesi kedaluwarsa, kirim target ulang.", show_alert=True)
        return
    await query.answer("Scan dimulai…")
    await _run_and_show(query, target)


@router.callback_query(ScanCB.filter(F.action == "refresh"))
async def cb_refresh(query: CallbackQuery, callback_data: ScanCB) -> None:
    if not limiter.allow(query.from_user.id)[0]:
        retry = limiter.retry_after(query.from_user.id)
        await query.answer(f"Terlalu banyak permintaan. Tunggu {retry} detik.", show_alert=True)
        return
    session = sessions.get(query.from_user.id)
    target = session.get_target(callback_data.value)
    if not target:
        await query.answer("Sesi kedaluwarsa, kirim target ulang.", show_alert=True)
        return
    dropped = _get_http().clear(target)
    await query.answer(f"Cache dibersihkan ({dropped} entri). Scanning ulang…")
    await _run_and_show(query, target)


def _stats_text() -> str:
    snap = stats.snapshot()
    hours, rem = divmod(snap["uptime"], 3600)
    kinds = "\n".join(f"  • {k}: {v}" for k, v in sorted(snap["kinds"].items())) or "  • n/a"
    return (
        "📊 <b>Statistik</b>\n\n"
        f"Uptime: <code>{hours}j {rem // 60}m</code>\n"
        f"Total scan: <code>{snap['scans']}</code>\n"
        f"Pengguna unik: <code>{snap['users']}</code>\n"
        f"Error: <code>{snap['errors']}</code>\n\n"
        f"<b>Per jenis</b>\n{kinds}"
    )


@router.message(Command("stats"))
async def cmd_stats(message: Message) -> None:
    if not _is_admin(message.from_user.id):
        await message.answer("Khusus admin.", reply_markup=_menu(message.from_user.id))
        return
    await message.answer(_stats_text(), reply_markup=keyboards.back_menu())


@router.callback_query(ScanCB.filter(F.action == "stats"))
async def cb_stats(query: CallbackQuery) -> None:
    if not _is_admin(query.from_user.id):
        await query.answer("Khusus admin.", show_alert=True)
        return
    await query.answer()
    await _safe_edit(query, _stats_text(), keyboards.back_menu())


@router.callback_query(SectionCB.filter(F.action == "open"))
async def cb_section(query: CallbackQuery, callback_data: SectionCB) -> None:
    result = await _require(query, callback_data.value)
    if not result:
        return
    await query.answer()
    await _safe_edit(
        query,
        render_section_detail(result, callback_data.key),
        keyboards.result_menu(result, callback_data.value, expanded=True),
    )


@router.callback_query(SectionCB.filter(F.action == "menu"))
async def cb_result_menu(query: CallbackQuery, callback_data: SectionCB) -> None:
    result = await _require(query, callback_data.value)
    if not result:
        return
    await query.answer()
    session = sessions.get(query.from_user.id)
    recent = session.recent_results(exclude=callback_data.value)
    await _safe_edit(
        query,
        render_summary(result),
        keyboards.result_menu(result, callback_data.value, recent=recent, session=session),
    )


@router.callback_query(SectionCB.filter(F.action == "all"))
async def cb_all(query: CallbackQuery, callback_data: SectionCB) -> None:
    result = await _require(query, callback_data.value)
    if not result:
        return
    await query.answer()
    chunks = render_full(result)
    await _safe_edit(query, chunks[0], keyboards.result_menu(result, callback_data.value, expanded=True))
    for chunk in chunks[1:]:
        await query.message.answer(chunk, disable_web_page_preview=True)


@router.callback_query(SectionCB.filter(F.action == "json"))
async def cb_json(query: CallbackQuery, callback_data: SectionCB) -> None:
    result = await _require(query, callback_data.value)
    if not result:
        return
    await query.answer("Menyiapkan JSON…")
    payload = {
        "target": result["target"],
        "kind": result["kind"],
        "generated": result.get("generated"),
        "risk": result.get("risk"),
        "verdict": result.get("verdict"),
        "elapsed_ms": result.get("elapsed_ms"),
        "warnings": result.get("warnings") or [],
        "sources": result.get("sources"),
        "sections": [
            {
                "key": s.get("key"),
                "title": s["title"],
                "rows": dict(s["rows"]),
                **({"notes": s["notes"]} if s.get("notes") else {}),
            }
            for s in result.get("sections", [])
        ],
    }
    pretty = json.dumps(payload, indent=2, ensure_ascii=False)
    for chunk in chunk_text(pretty, 3600):
        await query.message.answer(f"<pre>{html.escape(chunk)}</pre>")


@router.callback_query(SectionCB.filter(F.action == "export"))
async def cb_export(query: CallbackQuery, callback_data: SectionCB) -> None:
    result = await _require(query, callback_data.value)
    if not result:
        return
    await query.answer("Menyiapkan TXT…")
    filename = "ipintel-" + "".join(c if c.isalnum() or c in "-._" else "_" for c in result["target"]) + ".txt"
    document = BufferedInputFile(raw_export(result).encode("utf-8"), filename=filename)
    try:
        await query.message.answer_document(
            document, caption=f"📄 Laporan teks <code>{html.escape(result['target'])}</code>"
        )
    except Exception:
        await query.message.answer("❌ Gagal mengirim file laporan.")


@router.message(F.text & ~F.text.startswith("/"))
async def on_text(message: Message) -> None:
    await _handle_target(message, message.text or "")


@router.message(F.text.startswith("/"))
async def on_unknown_command(message: Message) -> None:
    command = (message.text or "").split(maxsplit=1)[0][:32]
    await message.answer(
        f"❓ Perintah <code>{html.escape(command)}</code> tidak dikenal.\n"
        "Ketik /help untuk daftar perintah, atau kirim IP, domain, atau ASN langsung.",
        reply_markup=_menu(message.from_user.id),
    )


async def _handle_target(message: Message, raw: str) -> None:
    target = clean_target(raw)
    if target_kind(target) == "unknown":
        await message.answer(
            "❓ Format tidak dikenali.\n\nKirim IP (<code>8.8.8.8</code>), "
            "domain (<code>example.com</code>), atau ASN (<code>AS15169</code>).",
            reply_markup=_menu(message.from_user.id),
        )
        return
    allowed, retry = limiter.allow(message.from_user.id)
    if not allowed:
        await message.answer(f"⏳ Terlalu banyak permintaan. Tunggu {retry} detik lalu coba lagi.")
        return
    status = await message.answer(
        f"⏳ <i>Scanning <code>{html.escape(target)}</code>…</i>",
        reply_markup=keyboards.cancel_menu(),
    )
    await _deliver(status, target, message.from_user.id)


@router.message()
async def on_other(message: Message) -> None:
    await message.answer(
        "Kirim target berupa teks: IP, domain, atau ASN.", reply_markup=_menu(message.from_user.id)
    )


@router.error()
async def on_error(event: ErrorEvent) -> bool:
    stats.errors += 1
    update = event.update
    detail = f"{type(event.exception).__name__}: {event.exception}"
    if isinstance(event.exception, TelegramBadRequest) and "message is not modified" in detail.lower():
        return True
    try:
        if update.callback_query:
            await update.callback_query.answer("Terjadi kesalahan saat memproses tombol.", show_alert=True)
            if update.callback_query.message:
                await update.callback_query.message.edit_text(
                    "❌ Terjadi kesalahan tak terduga. Coba lagi.",
                    reply_markup=keyboards.back_menu(),
                )
        elif update.message:
            await update.message.answer(
                "❌ Terjadi kesalahan tak terduga saat memproses pesan. Coba lagi.",
                reply_markup=_menu(update.message.from_user.id if update.message.from_user else 0),
            )
    except Exception:
        pass
    logging.getLogger("ipintel").exception("update failed: %s", detail)
    return True


async def _require(query: CallbackQuery, token: str) -> Optional[dict]:
    result = sessions.get(query.from_user.id).get_result(token)
    if not result:
        await query.answer("Hasil kedaluwarsa, scan ulang.", show_alert=True)
    return result


def _start_ticker(edit_fn, base: str, interval: float = 5.0):
    """Edit ``base`` with a running elapsed counter so long scans show progress."""
    started = time.monotonic()
    stop = asyncio.Event()

    async def run() -> None:
        while True:
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
                return
            except asyncio.TimeoutError:
                pass
            elapsed = int(time.monotonic() - started)
            try:
                await edit_fn(f"{base}\n⏱ <i>{elapsed}s</i>")
            except Exception:
                return

    return asyncio.create_task(run()), stop


async def _stop_ticker(task: asyncio.Task, stop: asyncio.Event) -> None:
    stop.set()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    except Exception:
        logging.getLogger("ipintel").debug("progress ticker failed", exc_info=True)


async def _safe_edit(query: CallbackQuery, text: str, markup) -> None:
    try:
        await query.message.edit_text(text, reply_markup=markup, disable_web_page_preview=True)
        return
    except TelegramBadRequest as exc:
        if "message is not modified" in str(exc).lower():
            return
    except Exception:
        pass
    try:
        await query.message.answer(text, reply_markup=markup, disable_web_page_preview=True)
    except Exception:
        logging.getLogger("ipintel").warning("could not render response for user %s", query.from_user.id)


async def _run_and_show(query: CallbackQuery, target: str) -> None:
    status_text = f"⏳ <i>Scanning <code>{html.escape(clean_target(target))}</code>…</i>"
    await _safe_edit(query, status_text, keyboards.cancel_menu())

    async def progress(text: str) -> None:
        await query.message.edit_text(text, reply_markup=keyboards.cancel_menu())

    ticker, stop = _start_ticker(progress, status_text)
    try:
        result = await _scan(clean_target(target), query.from_user.id)
    finally:
        await _stop_ticker(ticker, stop)
    if isinstance(result, str):
        await _safe_edit(query, result, keyboards.back_menu())
        return
    session = sessions.get(query.from_user.id)
    token = session.put_result(result["target"], result)
    await _safe_edit(
        query,
        render_summary(result),
        keyboards.result_menu(result, token, recent=session.recent_results(exclude=token), session=session),
    )


async def _deliver(message: Message, target: str, user_id: int) -> None:
    base = f"⏳ <i>Scanning <code>{html.escape(clean_target(target))}</code>…</i>"

    async def progress(text: str) -> None:
        await message.edit_text(text, reply_markup=keyboards.cancel_menu())

    ticker, stop = _start_ticker(progress, base)
    try:
        result = await _scan(clean_target(target), user_id)
    finally:
        await _stop_ticker(ticker, stop)
    if isinstance(result, str):
        await message.edit_text(result, reply_markup=_menu(user_id))
        return
    session = sessions.get(user_id)
    token = session.put_result(result["target"], result)
    markup = keyboards.result_menu(
        result, token, recent=session.recent_results(exclude=token), session=session
    )
    try:
        await message.edit_text(render_summary(result), reply_markup=markup, disable_web_page_preview=True)
    except Exception:
        await message.answer(render_summary(result), reply_markup=markup, disable_web_page_preview=True)


async def _scan(target: str, user_id: int):
    kind = target_kind(target)
    http = _get_http()
    lock = _user_lock(user_id)
    if lock.locked():
        return "⏳ Masih ada scan berjalan. Tunggu sampai selesai lalu coba lagi."
    async with lock:
        try:
            if kind == "ip":
                result = await scanner.scan_ip(http, target)
            elif kind == "domain":
                result = await scanner.scan_domain(http, target)
            elif kind == "asn":
                result = await scanner.scan_asn(http, parse_asn(target))
            else:
                return "❓ Target tidak valid."
        except Exception as exc:
            stats.errors += 1
            logging.getLogger("ipintel").exception("scan failed for %s", target)
            name = html.escape(type(exc).__name__)
            detail = html.escape(str(exc))[:200]
            return f"❌ Scan gagal: <code>{name}</code>\n<i>{detail}</i>"
    stats.hit(user_id, kind)
    return result


_http = None


def _get_http():
    from app.services.http import HttpService

    global _http
    if _http is None:
        _http = HttpService()
    return _http


async def close_http() -> None:
    global _http
    if _http is not None:
        await _http.close()
        _http = None
