from __future__ import annotations

import asyncio
import logging
import signal
import sys

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.types import BotCommand

from app.config import settings
from app.handlers import BOT_COMMANDS, close_http, router

log = logging.getLogger("ipintel")


def _build_bot() -> Bot:
    return Bot(token=settings.token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))


async def _set_commands(bot: Bot) -> None:
    try:
        await bot.set_my_commands([BotCommand(command=name, description=desc) for name, desc in BOT_COMMANDS])
    except Exception as exc:
        log.warning("Could not set bot commands: %s", exc)


async def _notify_admins(bot: Bot, text: str) -> None:
    for admin_id in settings.admin_ids:
        try:
            await bot.send_message(admin_id, text, disable_web_page_preview=True)
        except Exception as exc:
            log.warning("Could not notify admin %s: %s", admin_id, exc)


async def _amain() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    logging.getLogger("aiogram.event").setLevel(logging.WARNING)
    if not settings.token:
        raise SystemExit("BOT_TOKEN belum diisi. Buka app/config.py dan isi nilai BOT_TOKEN.")

    bot = _build_bot()
    dp = Dispatcher()
    dp.include_router(router)
    dp.shutdown.register(close_http)

    me = await bot.get_me()
    log.info("Starting @%s", me.username)
    await _set_commands(bot)
    await _notify_admins(bot, f"✅ <b>IP INTEL</b> online sebagai @{me.username}")
    try:
        await bot.delete_webhook(drop_pending_updates=True)
        await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())
    finally:
        await close_http()
        await bot.session.close()
        log.info("Stopped")


async def _amain_with_signals() -> None:
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: task and task.cancel())
        except (NotImplementedError, RuntimeError, ValueError):
            return
    await _amain()


async def main() -> None:
    use_signals = sys.platform != "win32"
    try:
        if use_signals:
            await _amain_with_signals()
        else:
            await _amain()
    except asyncio.CancelledError:
        log.info("Interrupted")
        raise SystemExit(0) from None


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        pass
