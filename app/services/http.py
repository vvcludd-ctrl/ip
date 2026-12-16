from __future__ import annotations

import asyncio
import json as jsonlib
import time
from typing import Any, Optional

import aiohttp

from app.config import settings

USER_AGENT = "IPIntelBot/1.0 (Telegram; +https://core.telegram.org/bots)"


class HttpService:
    """Shared aiohttp client with TTL cache, retries and per-key dedupe."""

    def __init__(self, timeout: float | None = None, ttl: int | None = None) -> None:
        self.timeout = timeout or settings.http_timeout
        self.ttl = ttl if ttl is not None else settings.cache_ttl
        self._session: Optional[aiohttp.ClientSession] = None
        self._cache: dict[str, tuple[float, Any]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def start(self) -> None:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            )

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None
        self._cache.clear()
        self._locks.clear()

    def clear(self, match: str | None = None) -> int:
        """Drop cached responses (all, or only keys containing ``match``)."""
        if match is None:
            count = len(self._cache)
            self._cache.clear()
            return count
        keys = [key for key in self._cache if match in key]
        for key in keys:
            self._cache.pop(key, None)
        return len(keys)

    def _fresh(self, key: str) -> Any:
        hit = self._cache.get(key)
        if hit and hit[0] > time.monotonic():
            return hit[1]
        if hit:
            self._cache.pop(key, None)
        return None

    def _store(self, key: str, value: Any) -> Any:
        if value is not None and self.ttl > 0:
            now = time.monotonic()
            if len(self._cache) > 2000:
                for stale in [k for k, (exp, _) in self._cache.items() if exp <= now]:
                    self._cache.pop(stale, None)
                while len(self._cache) > 1000:
                    self._cache.pop(next(iter(self._cache)))
            self._cache[key] = (now + self.ttl, value)
        return value

    async def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict | None = None,
        headers: dict | None = None,
        data: Any = None,
        json_body: Any = None,
        allow_redirects: bool = True,
        retries: int = 2,
        max_redirects: int = 5,
    ) -> tuple[Optional[int], Any, dict, str]:
        await self.start()
        assert self._session is not None
        last_error = ""
        for attempt in range(retries + 1):
            try:
                async with self._session.request(
                    method,
                    url,
                    params=params,
                    headers=headers,
                    data=data,
                    json=json_body,
                    allow_redirects=allow_redirects,
                    max_redirects=max_redirects,
                ) as resp:
                    body = await resp.read()
                    ctype = resp.headers.get("Content-Type", "")
                    payload: Any
                    if "json" in ctype or url.endswith((".json", "/json")):
                        try:
                            payload = jsonlib.loads(body)
                        except (ValueError, UnicodeDecodeError):
                            payload = body.decode("utf-8", "replace")
                    else:
                        payload = body.decode("utf-8", "replace")
                    status = resp.status
                    if status >= 500 and attempt < retries:
                        await asyncio.sleep(0.4 * (attempt + 1))
                        continue
                    return status, payload, dict(resp.headers), str(resp.url)
            except aiohttp.TooManyRedirects:
                return None, None, {}, "too many redirects (possible redirect loop)"
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < retries:
                    await asyncio.sleep(0.4 * (attempt + 1))
        return None, None, {}, last_error

    async def get_json(self, url: str, params: dict | None = None, **kw) -> Any:
        key = f"json::{url}::{sorted((params or {}).items())}"
        cached = self._fresh(key)
        if cached is not None:
            return cached
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._fresh(key)
            if cached is not None:
                return cached
            status, payload, _, _ = await self._request("GET", url, params=params, **kw)
            if status and 200 <= status < 300 and isinstance(payload, (dict, list)):
                return self._store(key, payload)
            return None

    async def get_text(self, url: str, params: dict | None = None, **kw) -> str | None:
        key = f"text::{url}::{sorted((params or {}).items())}"
        cached = self._fresh(key)
        if cached is not None:
            return cached
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            cached = self._fresh(key)
            if cached is not None:
                return cached
            status, payload, _, _ = await self._request("GET", url, params=params, **kw)
            if status and 200 <= status < 300 and isinstance(payload, str):
                return self._store(key, payload)
            return None

    async def get_raw(self, url: str, **kw):
        return await self._request("GET", url, retries=1, **kw)
