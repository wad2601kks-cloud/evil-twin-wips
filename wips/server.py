"""Authenticated HTTP(S) API + dashboard host."""
import argparse, csv, io, json, os, re, secrets, socket, ssl, time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .engine import Engine
from .store import ROOT, Store, load_config, verify_pw

cfg, store, engine = load_config(), Store(), None
sessions, fails = {}, {}
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ctype="application/json", headers=()):
        if isinstance(body, (dict, list)): body = json.dumps(body)
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", len(body)), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                     ("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"), *headers):
            self.send_header(k, str(v))
        self.end_headers(); self.wfile.write(body)

    def _user(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get("wips_sid")
        s = sessions.get(c.value) if c else None
        return s if s and s["exp"] > time.time() else None

    def _body(self):
        try: return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except Exception: return {}

    def do_GET(self):
        if self.path == "/":
            return self._send(200, open(os.path.join(ROOT, "static", "index.html"), "rb").read(), "text/html; charset=utf-8")
        u = self._user()
        if not u: return self._send(401, {"error": "login required"})
        if self.path == "/api/me": return self._send(200, {"user": u["user"], "role": u["role"]})
        if self.path == "/api/live-scan": return self._send(200, engine.snapshot())
        if self.path == "/api/events": return self._send(200, store.events())
        if self.path == "/api/audit" and u["role"] == "admin": return self._send(200, store.audits())
        if self.path == "/api/export.csv":
            out = io.StringIO(); w = csv.writer(out); w.writerow(["ts", "level", "kind", "detail"]); w.writerows(store.events(5000))
            return self._send(200, out.getvalue(), "text/csv", [("Content-Disposition", "attachment; filename=wips_events.csv")])
        self._send(404, {"error": "not found"})

    def do_POST(self):
        b, ip = self._body(), self.client_address[0]
        if self.path == "/api/login":
            if fails.get(ip, (0, 0))[0] >= 5 and time.time() - fails[ip][1] < 60:
                return self._send(429, {"error": "Too many attempts. Wait a minute."})
            rec = cfg["users"].get(str(b.get("user", "")))
            if not rec or not verify_pw(str(b.get("password", "")), rec["hash"]):
                fails[ip] = (fails.get(ip, (0, 0))[0] + 1, time.time())
                return self._send(401, {"error": "Wrong username or password"})
            fails.pop(ip, None)
            tok = secrets.token_urlsafe(32)
            sessions[tok] = {"user": b["user"], "role": rec["role"], "exp": time.time() + cfg["session_ttl"]}
            store.audit(b["user"], "login", ip)
            flags = "; Secure" if self.server.https else ""
            return self._send(200, {"role": rec["role"]}, headers=[("Set-Cookie", f"wips_sid={tok}; HttpOnly; SameSite=Strict; Path=/{flags}")])
        u = self._user()
        if not u: return self._send(401, {"error": "login required"})
        if self.path == "/api/logout":
            c = SimpleCookie(self.headers.get("Cookie", "")).get("wips_sid")
            if c: sessions.pop(c.value, None)
            return self._send(200, {"ok": True}, headers=[("Set-Cookie", "wips_sid=; Max-Age=0; Path=/")])
        action = {"/api/trust": "trust", "/api/mitigate": "block", "/api/reset": "reset"}.get(self.path)
        if not action: return self._send(404, {"error": "not found"})
        if u["role"] != "admin": return self._send(403, {"error": "Admin role required"})
        bssid = str(b.get("bssid", "")).lower()
        net = next((n for n in engine.snapshot()["nets"] if n["bssid"] == bssid), None)
        if not MAC.match(bssid) or (not net and action != "reset"):
            return self._send(400, {"error": "Unknown BSSID"})
        if action == "trust": store.trust(net["ssid"], bssid, net["auth"])
        elif action == "block": store.block(net["ssid"], bssid)
        else: store.reset(bssid)
        engine.notified.discard(bssid)
        store.audit(u["user"], action, f"{bssid} {net['ssid'] if net else ''}")
        self._send(200, {"ok": True})


def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80)); return s.getsockname()[0]
    except Exception: return "127.0.0.1"


def main():
    global engine
    ap = argparse.ArgumentParser(description="Evil Twin WIPS")
    ap.add_argument("--lan", action="store_true", help="listen on all interfaces (default: localhost only)")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--https", action="store_true", help="use cert.pem / key.pem in project root")
    a = ap.parse_args()
    engine = Engine(store, cfg); engine.start()
    host = "0.0.0.0" if a.lan else "127.0.0.1"
    for port in range(a.port, a.port + 10):
        try: srv = ThreadingHTTPServer((host, port), Handler); break
        except OSError: continue
    else: raise SystemExit("No free port")
    srv.https = a.https
    if a.https:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(ROOT, "cert.pem"), os.path.join(ROOT, "key.pem"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    scheme, shown = ("https" if a.https else "http"), (lan_ip() if a.lan else "127.0.0.1")
    print(f"Dashboard: {scheme}://{shown}:{port}")
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
