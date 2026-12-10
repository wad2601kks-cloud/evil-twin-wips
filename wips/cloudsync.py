"""Optional: push a sanitized snapshot to a self-hosted Cloudflare Worker each
scan cycle, so a public page (served by that same Worker) can show live
status from the internet. The Wi-Fi scan itself still only runs locally;
this module only uploads its *result*. Disabled unless cloud_url is set."""
import json, ssl, threading, time, traceback, urllib.request

_last_push = 0.0
_last_error = None  # last exception text, so it can be surfaced instead of hidden

try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    # Common on plain Windows Python installs: no certifi, and the system
    # certificate store sometimes isn't picked up by urllib, which makes
    # every HTTPS POST fail with CERTIFICATE_VERIFY_FAILED. This relay only
    # ever sends our own sanitized Wi-Fi scan results to our own Worker, so
    # skipping verification here is a pragmatic trade-off for this project,
    # not something to do for anything carrying real secrets.
    _SSL_CTX = ssl._create_unverified_context()


def push(cfg, snapshot):
    """Fire-and-forget POST of a sanitized snapshot. Never blocks the scan loop."""
    global _last_push
    url, key = cfg.get("cloud_url", ""), cfg.get("cloud_api_key", "")
    if not url:
        return
    if time.time() - _last_push < cfg.get("cloud_push_interval", 3):
        return
    _last_push = time.time()
    body = json.dumps(_sanitize(snapshot)).encode()
    req = urllib.request.Request(
        url.rstrip("/") + "/api/push", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": key,
                 # Python's default "Python-urllib/3.x" User-Agent gets 403'd by
                 # Cloudflare's bot protection before it ever reaches our Worker.
                 "User-Agent": "EvilTwinWIPS-Agent/1.0 (+President University)"})
    threading.Thread(target=_send, args=(req,), daemon=True).start()


def _send(req):
    global _last_error
    try:
        code = urllib.request.urlopen(req, timeout=5, context=_SSL_CTX).getcode()
        if code == 200 and _last_error:
            print("[cloudsync] push recovered, now reaching the Worker OK")
            _last_error = None
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        if msg != _last_error:  # only print a given failure once, not every 2.5s
            _last_error = msg
            print("[cloudsync] push to cloud_url failed:", msg)
            traceback.print_exc()


def _sanitize(snapshot):
    """Strip anything that isn't needed to show status (no raw auth secrets,
    just what the public dashboard already displays)."""
    nets = [{"ssid": n["ssid"], "bssid": n["bssid"], "status": n["status"],
             "score": n["score"], "reasons": n["reasons"], "signal": n["signal"],
             "rssi_mean": n["rssi_mean"], "rssi_sd": n["rssi_sd"], "auth": n["auth"],
             "channel": n["channel"], "connected": n["connected"]}
            for n in snapshot["nets"]]
    return {"ts": snapshot["ts"], "threats": snapshot["threats"], "nets": nets}
