from __future__ import annotations

import time
from collections import OrderedDict, deque
from typing import Any, Optional

from app.config import settings


class UserSession:
    """Per-user token store so callback_data stays short (Telegram limit: 64 bytes)."""

    def __init__(self, limit: int = 200) -> None:
        self.limit = limit
        self.counter = 0
        self.targets: OrderedDict[str, str] = OrderedDict()
        self.results: dict[str, dict] = {}

    def _next(self) -> str:
        self.counter += 1
        return f"t{self.counter:x}"

    def put_target(self, target: str) -> str:
        for token, value in self.targets.items():
            if value == target:
                self.targets.move_to_end(token)
                return token
        token = self._next()
        self.targets[token] = target
        while len(self.targets) > self.limit:
            old, _ = self.targets.popitem(last=False)
            self.results.pop(old, None)
        return token

    def get_target(self, token: str) -> Optional[str]:
        return self.targets.get(token)

    def put_result(self, target: str, result: dict) -> str:
        token = self.put_target(target)
        self.results[token] = result
        return token

    def get_result(self, token: str) -> Optional[dict]:
        return self.results.get(token)

    def recent_results(self, exclude: str | None = None, limit: int = 5) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for token in reversed(self.results):
            if token == exclude or token not in self.targets:
                continue
            out.append((token, self.targets[token]))
            if len(out) >= limit:
                break
        return out

    def drop_result(self, token: str) -> None:
        self.results.pop(token, None)


class SessionStore:
    def __init__(self, max_users: int = 5000) -> None:
        self.max_users = max_users
        self._data: OrderedDict[int, UserSession] = OrderedDict()

    def get(self, user_id: int) -> UserSession:
        session = self._data.get(user_id)
        if session is None:
            session = UserSession()
            self._data[user_id] = session
        self._data.move_to_end(user_id)
        while len(self._data) > self.max_users:
            self._data.popitem(last=False)
        return session


class RateLimiter:
    def __init__(self, limit: int = 12, window: int = 60) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[int, deque[float]] = {}
        self._last_prune = time.monotonic()

    def allow(self, user_id: int) -> tuple[bool, int]:
        now = time.monotonic()
        bucket = self._hits.setdefault(user_id, deque())
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            retry = int(self.window - (now - bucket[0])) + 1
            return False, max(retry, 1)
        bucket.append(now)
        if len(self._hits) > 20000 or now - self._last_prune > self.window * 10:
            self._last_prune = now
            for uid in [uid for uid, hits in self._hits.items() if not hits or now - hits[-1] > self.window]:
                self._hits.pop(uid, None)
        return True, 0

    def retry_after(self, user_id: int) -> int:
        bucket = self._hits.get(user_id)
        if not bucket:
            return 0
        remaining = self.window - (time.monotonic() - bucket[0])
        return max(int(remaining) + 1, 1)


class Stats:
    def __init__(self) -> None:
        self.started_at = time.time()
        self.scans = 0
        self.users: set[int] = set()
        self.kinds: dict[str, int] = {}
        self.errors = 0

    def hit(self, user_id: int, kind: str) -> None:
        self.scans += 1
        self.users.add(user_id)
        self.kinds[kind] = self.kinds.get(kind, 0) + 1

    def snapshot(self) -> dict[str, Any]:
        return {
            "uptime": int(time.time() - self.started_at),
            "scans": self.scans,
            "users": len(self.users),
            "kinds": dict(self.kinds),
            "errors": self.errors,
        }


sessions = SessionStore()
limiter = RateLimiter(limit=settings.rate_limit, window=settings.rate_window)
stats = Stats()
