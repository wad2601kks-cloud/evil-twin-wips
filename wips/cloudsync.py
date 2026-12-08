"""Optional: push a sanitized snapshot to a self-hosted Cloudflare Worker each
scan cycle, so a public page (served by that same Worker) can show live
status from the internet. The Wi-Fi scan itself still only runs locally;
this module only uploads its *result*. Disabled unless cloud_url is set."""
import json, threading, time, urllib.request

_last_push = 0.0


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
        headers={"Content-Type": "application/json", "X-API-Key": key})
    threading.Thread(target=_send, args=(req,), daemon=True).start()


def _send(req):
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass  # offline or worker unreachable: next cycle tries again


def _sanitize(snapshot):
    """Strip anything that isn't needed to show status (no raw auth secrets,
    just what the public dashboard already displays)."""
    nets = [{"ssid": n["ssid"], "bssid": n["bssid"], "status": n["status"],
             "score": n["score"], "reasons": n["reasons"], "signal": n["signal"],
             "rssi_mean": n["rssi_mean"], "rssi_sd": n["rssi_sd"], "auth": n["auth"],
             "channel": n["channel"], "connected": n["connected"]}
            for n in snapshot["nets"]]
    return {"ts": snapshot["ts"], "threats": snapshot["threats"], "nets": nets}
