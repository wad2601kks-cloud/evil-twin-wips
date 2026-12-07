"""RF telemetry via Windows netsh (English + Indonesian Windows labels)."""
import os, re, subprocess

_CF = 0x08000000 if os.name == "nt" else 0
KEYS = {"authentication": "auth", "autentikasi": "auth", "encryption": "cipher",
        "enkripsi": "cipher", "signal": "signal", "sinyal": "signal",
        "radio type": "radio", "jenis radio": "radio", "channel": "channel", "saluran": "channel"}


def _run(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, errors="ignore",
                              timeout=10, creationflags=_CF).stdout
    except Exception:
        return ""


def scan():
    nets, ssid, auth, cipher, cur = [], "", "", "", None
    for line in _run(["netsh", "wlan", "show", "networks", "mode=bssid"]).splitlines():
        m = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            ssid, auth, cipher, cur = m.group(1).strip(), "", "", None
            continue
        m = re.match(r"\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line)
        if m:
            cur = {"ssid": ssid or "<hidden>", "bssid": m.group(1).lower(), "auth": auth,
                   "cipher": cipher, "signal": 0, "radio": "", "channel": 0}
            nets.append(cur)
            continue
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        f = KEYS.get(k.lower())
        if not f:
            continue
        if cur is None:
            if f == "auth": auth = v
            elif f == "cipher": cipher = v
        elif f in ("signal", "channel"):
            cur[f] = int(re.sub(r"\D", "", v) or 0)
        elif f == "radio":
            cur[f] = v
    return nets


def connected_bssid():
    for line in _run(["netsh", "wlan", "show", "interfaces"]).splitlines():
        m = re.match(r"\s*(?:AP )?BSSID\s*:\s*([0-9a-fA-F:]{17})", line)
        if m:
            return m.group(1).lower()
    return None


def disconnect():
    _run(["netsh", "wlan", "disconnect"])


def delete_profile(ssid):
    _run(["netsh", "wlan", "delete", "profile", f"name={ssid}"])
