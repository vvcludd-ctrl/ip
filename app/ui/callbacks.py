from __future__ import annotations

from aiogram.filters.callback_data import CallbackData


class ScanCB(CallbackData, prefix="scan"):
    action: str
    value: str = ""


class SectionCB(CallbackData, prefix="sec"):
    action: str
    key: str = ""
    value: str = ""
