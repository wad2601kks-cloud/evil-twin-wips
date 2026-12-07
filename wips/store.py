"""SQLite persistence, config, password hashing."""
import hashlib, hmac, json, os, secrets, sqlite3, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CFG = {"scan_interval": 2.5, "layer3_interval": 30, "session_ttl": 3600,
               "purge_profile_on_block": False, "telegram_token": "", "telegram_chat_id": "", "users": {}}


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return f"{salt}${hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 200_000).hex()}"


def verify_pw(pw, stored):
    salt, _ = stored.split("$")
    return hmac.compare_digest(hash_pw(pw, salt), stored)


def load_config():
    path = os.path.join(ROOT, "config.json")
    cfg = dict(DEFAULT_CFG)
    if os.path.exists(path):
        cfg.update(json.load(open(path)))
    if not cfg["users"]:
        print("\n=== First run: credentials (shown once, change in config.json) ===")
        for user, role in (("admin", "admin"), ("viewer", "viewer")):
            pw = secrets.token_urlsafe(9)
            cfg["users"][user] = {"hash": hash_pw(pw), "role": role}
            print(f"  {user:7s} password: {pw}")
        print("=================================================================\n")
        json.dump(cfg, open(path, "w"), indent=2)
    return cfg


class Store:
    def __init__(self):
        self.db = sqlite3.connect(os.path.join(ROOT, "wips.db"), check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS trusted(ssid TEXT, bssid TEXT, auth TEXT, PRIMARY KEY(ssid,bssid));
        CREATE TABLE IF NOT EXISTS blacklist(bssid TEXT PRIMARY KEY, ssid TEXT);
        CREATE TABLE IF NOT EXISTS events(ts REAL, level TEXT, kind TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS audit(ts REAL, user TEXT, action TEXT, target TEXT);""")

    def _q(self, sql, args=(), fetch=False):
        with self.lock:
            cur = self.db.execute(sql, args); self.db.commit()
            return cur.fetchall() if fetch else None

    def trusted(self):
        out = {}
        for ssid, bssid, auth in self._q("SELECT ssid,bssid,auth FROM trusted", fetch=True):
            e = out.setdefault(ssid, {"bssids": set(), "auth": ""})
            e["bssids"].add(bssid); e["auth"] = e["auth"] or auth
        return out

    def blacklist(self):
        return {r[0] for r in self._q("SELECT bssid FROM blacklist", fetch=True)}

    def trust(self, ssid, bssid, auth):
        self._q("DELETE FROM blacklist WHERE bssid=?", (bssid,))
        self._q("INSERT OR REPLACE INTO trusted VALUES(?,?,?)", (ssid, bssid, auth))

    def block(self, ssid, bssid):
        self._q("DELETE FROM trusted WHERE bssid=?", (bssid,))
        self._q("INSERT OR REPLACE INTO blacklist VALUES(?,?)", (bssid, ssid))

    def reset(self, bssid):
        self._q("DELETE FROM trusted WHERE bssid=?", (bssid,))
        self._q("DELETE FROM blacklist WHERE bssid=?", (bssid,))

    def event(self, level, kind, detail):
        self._q("INSERT INTO events VALUES(?,?,?,?)", (time.time(), level, kind, detail))

    def events(self, n=100):
        return self._q("SELECT ts,level,kind,detail FROM events ORDER BY ts DESC LIMIT ?", (n,), True)

    def audit(self, user, action, target):
        self._q("INSERT INTO audit VALUES(?,?,?,?)", (time.time(), user, action, target))

    def audits(self, n=100):
        return self._q("SELECT ts,user,action,target FROM audit ORDER BY ts DESC LIMIT ?", (n,), True)
