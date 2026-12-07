"""Multi-feature risk scoring (0-100) + O(1) sliding-window RSSI statistics."""
from collections import deque

WEIGHTS = {"ssid_clone": 35, "oui_mismatch": 25, "local_admin_mac": 15,
           "security_mismatch": 20, "duplicate_ssid": 20,
           "stronger_than_trusted": 10, "rssi_anomaly": 10}
T_THREAT, T_SUSPICIOUS = 60, 30


class RssiTracker:
    """Per-BSSID deque(maxlen=1000) with running sum / sum-of-squares."""
    def __init__(self, n=1000):
        self.n, self.d = n, {}

    def push(self, bssid, v):
        w, s, sq = self.d.setdefault(bssid, [deque(maxlen=self.n), 0.0, 0.0])
        z = 0.0
        if len(w) >= 10:
            mean = s / len(w)
            sd = max((max(sq / len(w) - mean * mean, 0)) ** 0.5, 2.0)
            z = abs(v - mean) / sd
        if len(w) == w.maxlen:
            old = w[0]; s -= old; sq -= old * old
        w.append(v); s += v; sq += v * v
        self.d[bssid][1:] = [s, sq]
        return z

    def stats(self, bssid):
        w, s, sq = self.d.get(bssid, [[], 0, 0])
        if not w: return 0.0, 0.0
        mean = s / len(w)
        return round(mean, 1), round(max(sq / len(w) - mean * mean, 0) ** 0.5, 2)


def locally_administered(bssid):
    return bool(int(bssid[1], 16) & 2)


def classify(n, trusted, blacklist, ssid_count, z, ref_signal):
    """Return (status, score, reasons). trusted: {ssid: {'bssids': set, 'auth': str}}"""
    b = n["bssid"]
    if b in blacklist:
        return "BLACKLISTED", 100, ["Blocked by operator"]
    t, hits = trusted.get(n["ssid"]), []
    if t:
        if b in t["bssids"]:
            return "SAFE", 0, ["Trusted BSSID"]
        sibling = any(b[:8] == x[:8] for x in t["bssids"])
        same_sec = not t["auth"] or t["auth"] == n["auth"]
        if sibling and same_sec:
            return "SAFE", 0, ["Dual-band sibling (same OUI, same security)"]
        hits.append(("ssid_clone", "Protected SSID from an untrusted BSSID"))
        if not sibling: hits.append(("oui_mismatch", "Vendor OUI differs from trusted AP"))
        if locally_administered(b): hits.append(("local_admin_mac", "Randomized / locally administered MAC"))
        if not same_sec: hits.append(("security_mismatch", f"Security {n['auth']} differs from {t['auth']}"))
        if ref_signal is not None and n["signal"] - ref_signal >= 15:
            hits.append(("stronger_than_trusted", "Signal much stronger than trusted AP"))
    elif ssid_count > 1:
        hits.append(("duplicate_ssid", "Several BSSIDs share an unmonitored SSID"))
        if locally_administered(b): hits.append(("local_admin_mac", "Randomized / locally administered MAC"))
    if z > 3:
        hits.append(("rssi_anomaly", f"RSSI anomaly (z={z:.1f})"))
    score = min(100, sum(WEIGHTS[k] for k, _ in hits))
    status = "EVIL_TWIN" if score >= T_THREAT else "SUSPICIOUS" if score >= T_SUSPICIOUS else "UNMONITORED"
    return status, score, [r for _, r in hits] or ["No indicators"]
