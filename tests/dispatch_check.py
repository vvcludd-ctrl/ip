from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

from aiogram import Bot, Dispatcher
from aiogram.types import CallbackQuery, Chat, ErrorEvent, Message, Update, User

from app.handlers import _get_http, close_http, router
from app.services import scanner
from app.ui.callbacks import ScanCB, SectionCB


class FakeBot(Bot):
    def __init__(self) -> None:
        super().__init__(token="123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        self.calls: list[tuple[str, dict]] = []
        self.session = MagicMock()
        self.session.close = AsyncMock()

    async def __call__(self, method, *args, **kwargs):
        self.calls.append((type(method).__name__, method.model_dump()))
        from aiogram.methods import AnswerCallbackQuery, EditMessageText, SendDocument, SendMessage

        if isinstance(method, (SendMessage, EditMessageText)):
            data = method.model_dump()
            chat_id = data.get("chat_id") or 7
            msg = Message(
                message_id=100 + len(self.calls),
                date=datetime.now(timezone.utc),
                chat=Chat(id=chat_id, type="private"),
                text=data.get("text", ""),
            )
            return msg.as_(self)
        if isinstance(method, SendDocument):
            return Message(
                message_id=200 + len(self.calls),
                date=datetime.now(timezone.utc),
                chat=Chat(id=7, type="private"),
                document=None,
            ).as_(self)
        if isinstance(method, AnswerCallbackQuery):
            return True
        return True

    async def get_me(self):
        return User(id=1, is_bot=True, first_name="bot", username="bot")

    async def delete_webhook(self, **kwargs):
        return True

    async def set_my_commands(self, *args, **kwargs):
        return True


def user(uid: int = 7) -> User:
    return User(id=uid, is_bot=False, first_name="Tester")


def make_message(text: str, uid: int = 7) -> Update:
    msg = Message(
        message_id=1,
        date=datetime.now(timezone.utc),
        chat=Chat(id=uid, type="private"),
        from_user=user(uid),
        text=text,
    )
    return Update(update_id=1, message=msg)


def make_callback(data: str, uid: int = 7) -> Update:
    msg = Message(
        message_id=1,
        date=datetime.now(timezone.utc),
        chat=Chat(id=uid, type="private"),
        from_user=user(uid),
        text="placeholder",
    )
    cb = CallbackQuery(
        id="cb1",
        from_user=user(uid),
        chat_instance="ci",
        data=data,
        message=msg,
    )
    return Update(update_id=2, callback_query=cb)


def assert_edited(calls: list[str], label: str) -> None:
    assert any("Edit" in c or "Send" in c for c in calls), f"{label}: {calls}"


async def main() -> None:
    bot = FakeBot()
    dp = Dispatcher()
    dp.include_router(router)

    async def feed(update: Update) -> list[str]:
        bot.calls.clear()
        await dp.feed_update(bot, update)
        return [name for name, _ in bot.calls]

    calls = await feed(make_message("/start"))
    assert "SendMessage" in calls, calls
    print("start ok:", calls)

    calls = await feed(make_message("/id"))
    assert "SendMessage" in calls, calls
    print("id ok:", calls)

    calls = await feed(make_message("/scan 8.8.8.8"))
    assert any("Edit" in c for c in calls), calls
    print("/scan target ok:", calls)

    calls = await feed(make_message("https://github.com/user/repo"))
    assert_edited(calls, "domain text")
    print("domain text ok:", calls)

    calls = await feed(make_message("AS13335"))
    print("asn text ok:", calls)

    calls = await feed(make_message("2001:4860:4860::8888"))
    print("ipv6 text ok:", calls)

    calls = await feed(make_message("this is not a target"))
    assert "SendMessage" in calls
    print("invalid text ok:", calls)

    calls = await feed(make_message("/nope"))
    assert "SendMessage" in calls
    print("unknown command ok:", calls)

    calls = await feed(make_callback(ScanCB(action="help").pack()))
    assert_edited(calls, "help")
    print("help button ok:", calls)

    calls = await feed(make_callback(ScanCB(action="samples").pack()))
    assert_edited(calls, "samples")
    print("samples button ok:", calls)

    from app.core.state import sessions

    session = sessions.get(7)
    result = await scanner.scan_ip(_get_http(), "1.1.1.1")
    token = session.put_result(result["target"], result)

    calls = await feed(make_callback(SectionCB(action="open", key="threat", value=token).pack()))
    assert_edited(calls, "section")
    print("section button ok:", calls)

    calls = await feed(make_callback(SectionCB(action="all", key="", value=token).pack()))
    assert_edited(calls, "all sections")
    print("all sections ok:", calls)

    calls = await feed(make_callback(SectionCB(action="menu", key="", value=token).pack()))
    assert_edited(calls, "section menu")
    print("section menu ok:", calls)

    calls = await feed(make_callback(SectionCB(action="json", key="", value=token).pack()))
    assert "SendMessage" in calls, calls
    print("json button ok:", calls)

    calls = await feed(make_callback(SectionCB(action="export", key="", value=token).pack()))
    assert "SendDocument" in calls, calls
    print("export button ok:", calls)

    calls = await feed(make_callback(ScanCB(action="prefix", value=token).pack()))
    assert_edited(calls, "prefix")
    print("prefix button ok:", calls)

    calls = await feed(make_callback(ScanCB(action="history").pack()))
    assert_edited(calls, "history")
    print("history ok:", calls)

    second = await scanner.scan_ip(_get_http(), "8.8.8.8")
    second_token = session.put_result(second["target"], second)
    calls = await feed(make_callback(ScanCB(action="compare_ask", value=second_token).pack()))
    assert_edited(calls, "compare ask")
    print("compare ask ok:", calls)

    calls = await feed(
        make_callback(ScanCB(action="compare", value=f"{second_token}_{token}").pack())
    )
    assert_edited(calls, "compare")
    print("compare ok:", calls)

    calls = await feed(make_callback(SectionCB(action="open", key="geo", value="bogus").pack()))
    assert "AnswerCallbackQuery" in calls, calls
    print("expired token ok:", calls)

    calls = await feed(make_callback(ScanCB(action="run", value="nope").pack()))
    assert "AnswerCallbackQuery" in calls, calls
    print("expired run ok:", calls)

    from app.core.state import stats
    from app.handlers import on_error

    error_update = make_message("boom").message.as_(bot)
    before = stats.errors
    handled = await on_error(
        ErrorEvent(update=Update(update_id=99, message=error_update), exception=RuntimeError("boom"))
    )
    assert handled is True and stats.errors == before + 1
    print("error handler ok")

    bound = make_callback(ScanCB(action="help").pack())
    callback_update = Update(
        update_id=98,
        callback_query=bound.callback_query.model_copy(
            update={"message": bound.callback_query.message.as_(bot)}
        ),
    )
    handled = await on_error(ErrorEvent(update=callback_update, exception=RuntimeError("boom")))
    assert handled is True
    print("error handler (callback) ok")

    await close_http()
    print("all dispatch checks passed")


if __name__ == "__main__":
    asyncio.run(main())
