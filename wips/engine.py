"""Scan loop, threat classification, active defense, layer-3 monitor."""
import ctypes, json, os, threading, time, urllib.parse, urllib.request
from collections import Counter
from . import cloudsync, netchecks, scanner
from .scoring import RssiTracker, classify

THREATS = {"EVIL_TWIN", "BLACKLISTED"}


class Engine:
    def __init__(self, store, cfg):
        self.store, self.cfg = store, cfg
        self.lock, self.rssi = threading.Lock(), RssiTracker(1000)
        self.snap = {"nets": [], "connected": None, "ts": 0}
        self.l3, self.notified = [], set()

    def start(self):
        for fn in (self._scan_loop, self._l3_loop):
            threading.Thread(target=fn, daemon=True).start()

    def snapshot(self):
        with self.lock:
            return dict(self.snap, layer3=self.l3, threats=sum(n["status"] in THREATS for n in self.snap["nets"]))

    def _scan_loop(self):
        while True:
            try: self._tick()
            except Exception as e: self.store.event("ERROR", "scan", repr(e))
            time.sleep(self.cfg["scan_interval"])

    def _tick(self):
        nets, cb = scanner.scan(), scanner.connected_bssid()
        trusted, bl = self.store.trusted(), self.store.blacklist()
        counts = Counter(n["ssid"] for n in nets)
        for n in nets:
            n["z"] = self.rssi.push(n["bssid"], n["signal"])
        ref = {}
        for n in nets:
            t = trusted.get(n["ssid"])
            if t and n["bssid"] in t["bssids"]:
                ref[n["ssid"]] = max(ref.get(n["ssid"], 0), n["signal"])
        for n in nets:
            n["status"], n["score"], n["reasons"] = classify(
                n, trusted, bl, counts[n["ssid"]], n.pop("z"), ref.get(n["ssid"]))
            n["rssi_mean"], n["rssi_sd"] = self.rssi.stats(n["bssid"])
            n["connected"] = n["bssid"] == cb
            if n["status"] in THREATS:
                self._defend(n)
        nets.sort(key=lambda x: -x["score"])
        with self.lock:
            self.snap = {"nets": nets, "connected": cb, "ts": time.time()}
        cloudsync.push(self.cfg, self.snapshot())

    def _defend(self, n):
        if n["bssid"] not in self.notified:
            self.notified.add(n["bssid"])
            msg = f"{n['status']}: '{n['ssid']}' [{n['bssid']}] score={n['score']} - {'; '.join(n['reasons'])}"
            self.store.event("CRITICAL", n["status"], msg)
            self._notify("WIPS ALERT", msg)
        if n["connected"]:
            scanner.disconnect()
            self.store.event("CRITICAL", "KILL_SWITCH", f"Disconnected from {n['bssid']} ({n['ssid']})")
            if n["status"] == "BLACKLISTED" and self.cfg["purge_profile_on_block"]:
                scanner.delete_profile(n["ssid"])

    def _notify(self, title, msg):
        if os.name == "nt":
            threading.Thread(target=lambda: ctypes.windll.user32.MessageBoxW(0, msg, title, 0x40010), daemon=True).start()
        tok, chat = self.cfg["telegram_token"], self.cfg["telegram_chat_id"]
        if tok and chat:
            try:
                data = urllib.parse.urlencode({"chat_id": chat, "text": f"{title}\n{msg}"}).encode()
                urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage", data, timeout=8)
            except Exception: pass

    def _l3_loop(self):
        last = {}
        while True:
            time.sleep(self.cfg["layer3_interval"])
            s = self.snapshot()
            if not s["connected"]: 
                with self.lock: self.l3 = []
                continue
            ssid = next((n["ssid"] for n in s["nets"] if n["connected"]), "?")
            res = netchecks.run_all(ssid)
            for r in res:
                if r["ok"] is False and last.get(r["name"]) is not False:
                    self.store.event("CRITICAL", "LAYER3", f"{r['name']}: {r['detail']}")
                    self._notify("WIPS LAYER-3 ALERT", f"{r['name']}: {r['detail']}")
                last[r["name"]] = r["ok"]
            with self.lock: self.l3 = res
