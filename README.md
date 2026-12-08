# Evil Twin WIPS (Windows, free, standard library only)

Host-based wireless intrusion prevention: multi-feature risk scoring, O(1) sliding-window RSSI statistics,
post-association layer-3 integrity checks, automatic kill-switch, authenticated dashboard, SQLite logs, Telegram alerts.

## Run
```
python -m wips                 # http://127.0.0.1:8080 (localhost only)
python -m wips --lan           # reachable from phone on same Wi-Fi (use HTTPS!)
python -m wips --https         # needs cert.pem + key.pem
```
First run prints `admin` / `viewer` passwords once and writes `config.json` (git-ignored).
Self-signed cert: `openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 -subj "/CN=wips"`

## Config (`config.json`)
`scan_interval`, `layer3_interval`, `session_ttl`, `purge_profile_on_block`, `telegram_token`, `telegram_chat_id`.

## Risk score (wips/scoring.py)
| Feature | Weight |
|---|---|
| Protected SSID from untrusted BSSID | 35 |
| OUI differs from trusted AP | 25 |
| Locally administered (randomized) MAC | 15 |
| Security type differs from trusted profile | 20 |
| Duplicate unmonitored SSID | 20 |
| Signal 15+ points above trusted AP | 10 |
| RSSI z-score > 3 | 10 |

Score >= 60 EVIL_TWIN, >= 30 SUSPICIOUS. Trusted BSSIDs and same-OUI/same-security siblings are SAFE. Operator Block = BLACKLISTED (100).

## Layer-3 checks (wips/netchecks.py)
ARP gateway MAC change, DNS vs DNS-over-HTTPS, captive-portal probe tampering, TLS certificate validation.

## Optional: a real live public dashboard (`cloud/`)

The Wi-Fi scan itself (`wips/scanner.py`, via Windows `netsh wlan`) can only ever run on the
protected laptop — no cloud server has a Wi-Fi radio, and browsers deliberately block JavaScript
from listing nearby networks (it would be a location-tracking vector). That part is not deployable,
on this project or any other WIPS.

What *is* deployable: the laptop's **agent** (`wips/cloudsync.py`) can push a sanitized snapshot
(SSID, BSSID, status, score, reasons, signal — no credentials) to a small **Cloudflare Worker**
every few seconds, and that Worker serves a **public page** that polls it. This is the same
agent-reports-to-cloud pattern real enterprise WIPS controllers use.

```
cd cloud
npx wrangler kv namespace create WIPS_KV     # paste the printed id into wrangler.toml
npx wrangler secret put API_KEY              # pick and enter a random key
npx wrangler deploy                          # prints your live *.workers.dev URL
```

Then add to `config.json` on the laptop running the scanner:
```json
"cloud_url": "https://evil-twin-wips-live.<your-subdomain>.workers.dev",
"cloud_api_key": "<the same key you entered above>"
```

Restart `python -m wips`. The `*.workers.dev` URL is now a real, live, publicly reachable
dashboard — it updates automatically as long as the laptop is on, connected to the internet, and
running the scanner. If the laptop goes offline, the page says so (data older than 15 seconds is
shown as stale) rather than displaying a frozen result as if it were current.

This step needs your own free Cloudflare account and Node.js (for `npx wrangler`); the deploy
link itself can only be produced by running it there, the same way deploying to any cloud account
needs that account's own credentials.

## Limitations
No monitor mode: no deauth-flood detection or clock-skew fingerprinting. OUI can be spoofed (mitigated by scoring).
The DNS check may false-alarm on CDN domains. Containment is endpoint-only. Test only on your own devices and networks.
