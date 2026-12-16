# IP INTEL Bot

Bot Telegram untuk intelijen jaringan: scan IP, domain, atau ASN, lalu tampilkan hasilnya per bagian lewat tombol inline.

## Fitur

- **IP** — geolokasi (ipwho.is, ipapi.is, ipinfo.io, ipapi.co, ip-api.com), RDAP + legacy WHOIS (IANA → RIR), ASN & prefix, reverse DNS + FCrDNS, DNSBL (Spamhaus, Barracuda, SpamCop, SORBS, UCEPROTECT, PSBL, DroneBL), Tor exit list, Shodan InternetDB (port terbuka, tag, CVE), abuse contact.
- **Domain** — registrasi RDAP/WHOIS, nameserver, record DNS (A/AAAA/MX/TXT/CAA/SOA), DMARC, SPF, DKIM multi-selector (dengan deteksi wildcard/empty key), DNSSEC, sertifikat TLS, header keamanan HTTP, host yang di-resolve, plus threat intel untuk IP utama (DNSBL, Tor, Shodan InternetDB, hosting/proxy).
- **ASN** — RIPEstat (holder, prefix IPv4/IPv6, tetangga routing), RDAP, WHOIS, Team Cymru.
- **UI** — ringkasan per bagian, detail per dataset, "Tampilkan Semua", ekspor TXT, salin JSON, prefix terdekat (IPv4 /24 & IPv6 /64), riwayat sesi, bandingkan dua hasil, refresh cache, contoh target, IP publik sendiri, progres scan berjalan.
- **Operasional** — rate limit per pengguna, cache HTTP dengan TTL, dedupe request, handler error global, penanganan perintah tak dikenal, statistik admin (`/stats`), perintah bot otomatis, shutdown rapi.

## Menjalankan

1. Buka `app/config.py`, isi `BOT_TOKEN` (dan `ADMIN_IDS` bila perlu) di blok **PENGATURAN**.
2. Install dependensi lalu jalankan:

```bash
pip install -r requirements.txt
python3 main.py
```

Butuh Python 3.10+.

## Konfigurasi (`app/config.py`)

Semua pengaturan diisi langsung di `app/config.py` pada blok **PENGATURAN** — tanpa file `.env`.

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `BOT_TOKEN` | kosong | Token bot dari @BotFather (wajib) |
| `ADMIN_IDS` | kosong | Daftar user ID admin, dipisah koma |
| `CACHE_TTL` | `300` | TTL cache HTTP (detik) |
| `HTTP_TIMEOUT` | `10` | Timeout request (detik) |
| `USER_RATE_LIMIT` | `12` | Jumlah scan per jendela waktu |
| `USER_RATE_WINDOW` | `60` | Panjang jendela rate limit (detik) |

## Perintah

- `/start` — menu utama
- `/scan <target>` — langsung scan (mis. `/scan 8.8.8.8`)
- `/ip` — deteksi IP publik bot
- `/id` — tampilkan user/chat ID
- `/stats` — statistik (admin)
- `/help` — bantuan

## Struktur

```
main.py                 entrypoint bot
app/config.py           pembacaan environment
app/handlers.py         router, perintah, callback
app/core/state.py       sesi, token callback, rate limiter, statistik
app/core/compare.py     perbandingan dua hasil scan
app/services/http.py    klien HTTP (cache, retry, dedupe)
app/services/geo.py     geolokasi, ASN, InternetDB
app/services/rdap.py    RDAP registry
app/services/whois.py   legacy WHOIS (IANA → RIR/registrar)
app/services/dns.py     DNS, DNSBL, TLS, HTTP probe
app/services/scanner.py orkestrasi scan + penilaian risiko
app/ui/                 keyboard, callback data, renderer
tests/                  smoke, UI, dan dispatch check
```

## Pemeriksaan

```bash
ruff check .
PYTHONPATH=. python3 tests/smoke.py --offline
PYTHONPATH=. python3 tests/ui_check.py --offline
PYTHONPATH=. python3 tests/dispatch_check.py   # butuh jaringan
PYTHONPATH=. python3 tests/smoke.py            # butuh jaringan
```
