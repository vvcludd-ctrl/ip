"""Konfigurasi bot.

Semua pengaturan diisi langsung di file ini — tidak perlu file .env.
Edit nilai di blok PENGATURAN di bawah, lalu simpan.
"""

from __future__ import annotations

from dataclasses import dataclass

# ==================== PENGATURAN ====================
# Token bot dari @BotFather. Wajib diisi, contoh: "123456789:AAH..."
BOT_TOKEN = "8838638150:AAGFfCNa8gqHqzUmSj17fA1VvWGPzmBSiQM"

# ID admin, pisahkan dengan koma bila lebih dari satu. Contoh: "12345678, 87654321"
ADMIN_IDS = "6708512466"

# Lama cache HTTP dalam detik (0 = cache dimatikan)
CACHE_TTL = 300

# Timeout request HTTP dalam detik
HTTP_TIMEOUT = 10

# Batas jumlah scan per pengguna dalam satu jendela waktu
USER_RATE_LIMIT = 12

# Panjang jendela rate limit dalam detik
USER_RATE_WINDOW = 60
# ====================================================


def _admin_ids(raw: str) -> tuple[int, ...]:
    ids: list[int] = []
    for part in str(raw).replace(" ", "").split(","):
        if part.isdigit() and int(part) not in ids:
            ids.append(int(part))
    return tuple(ids)


@dataclass(frozen=True)
class Settings:
    token: str
    admin_ids: tuple[int, ...]
    cache_ttl: int
    http_timeout: float
    rate_limit: int
    rate_window: int


settings = Settings(
    token=str(BOT_TOKEN).strip(),
    admin_ids=_admin_ids(ADMIN_IDS),
    cache_ttl=int(CACHE_TTL),
    http_timeout=float(HTTP_TIMEOUT),
    rate_limit=int(USER_RATE_LIMIT),
    rate_window=int(USER_RATE_WINDOW),
)
