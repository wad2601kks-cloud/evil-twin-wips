"""Layer-3+ post-association integrity checks. ok: True=pass, False=fail, None=unknown."""
import json, re, socket, ssl, urllib.request
from .scanner import _run

_arp_base = {}


def _gateway():
    m = re.search(r"(?:Default Gateway|Gateway Default)[ .]*:\s*((?:\d{1,3}\.){3}\d{1,3})", _run(["ipconfig"]))
    return m.group(1) if m else None


def check_arp(net_key):
    ip = _gateway()
    if not ip: return {"name": "ARP gateway", "ok": None, "detail": "No gateway found"}
    mac = next((p[1].replace("-", ":").lower() for p in (l.split() for l in _run(["arp", "-a"]).splitlines())
                if len(p) >= 2 and p[0] == ip), None)
    if not mac: return {"name": "ARP gateway", "ok": None, "detail": f"{ip} not in ARP table"}
    base = _arp_base.setdefault(f"{net_key}|{ip}", mac)
    ok = base == mac
    return {"name": "ARP gateway", "ok": ok, "detail": f"{ip} -> {mac}" + ("" if ok else f" (baseline {base})")}


def check_dns(host="example.com"):
    try:
        local = {a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)}
        req = urllib.request.Request(f"https://1.1.1.1/dns-query?name={host}&type=A",
                                     headers={"accept": "application/dns-json"})
        data = json.load(urllib.request.urlopen(req, timeout=5))
        remote = {a["data"] for a in data.get("Answer", []) if a.get("type") == 1}
    except Exception as e:
        return {"name": "DNS hijack", "ok": None, "detail": f"Check unavailable: {type(e).__name__}"}
    p = lambda s: {x.rsplit(".", 1)[0] for x in s}
    ok = bool(local & remote) or bool(p(local) & p(remote))
    return {"name": "DNS hijack", "ok": ok, "detail": f"local={sorted(local)} doh={sorted(remote)}"}


def check_portal():
    try:
        body = urllib.request.urlopen("http://www.msftconnecttest.com/connecttest.txt", timeout=5).read(100)
        ok = body.decode(errors="ignore").strip() == "Microsoft Connect Test"
        return {"name": "Captive portal", "ok": ok, "detail": "Probe response intact" if ok else "Probe was modified or redirected"}
    except Exception as e:
        return {"name": "Captive portal", "ok": None, "detail": f"Probe failed: {type(e).__name__}"}


def check_tls(host="www.cloudflare.com"):
    try:
        with socket.create_connection((host, 443), timeout=5) as s:
            with ssl.create_default_context().wrap_socket(s, server_hostname=host):
                pass
        return {"name": "TLS integrity", "ok": True, "detail": f"{host} certificate chain valid"}
    except ssl.SSLCertVerificationError as e:
        return {"name": "TLS integrity", "ok": False, "detail": f"Possible MitM: {e.verify_message}"}
    except OSError as e:
        return {"name": "TLS integrity", "ok": None, "detail": f"Unreachable: {type(e).__name__}"}


def run_all(net_key):
    return [check_arp(net_key), check_dns(), check_portal(), check_tls()]
