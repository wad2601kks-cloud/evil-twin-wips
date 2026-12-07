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

## Limitations
No monitor mode: no deauth-flood detection or clock-skew fingerprinting. OUI can be spoofed (mitigated by scoring).
The DNS check may false-alarm on CDN domains. Containment is endpoint-only. Test only on your own devices and networks.
