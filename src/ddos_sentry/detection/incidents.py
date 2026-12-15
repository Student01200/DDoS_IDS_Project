"""Merges consecutive alert windows for the same destination and family into ONE incident (start, end, peak,
window count). An incident closes after `close_after_s` seconds without a new alert. A 10-minute attack is then one
incident with 60 windows under it, not 60 unrelated alerts."""
import hashlib

# Families that the rate rule cannot tell apart are one incident: the rule sees "UDP" where the model sees reflection.
GROUP = {"UDP reflection": "UDP", "UDP flood": "UDP", "TCP SYN flood": "TCP", "HTTP flood": "HTTP", "Slow HTTP": "HTTP",
         "Application-layer": "HTTP"}


class IncidentTracker:
    def __init__(self, close_after_s=60):
        self.close_after_s = close_after_s
        self.open = {}                 # (dst, family) -> incident dict

    @staticmethod
    def _key(dst, family, start):
        return hashlib.sha1(f"{dst}|{family}|{start}".encode()).hexdigest()[:16]

    def add(self, alert, window_s):
        """Attach an alert (dict) to its incident; sets alert['incident_key']. Returns the incident dict."""
        k = (alert["dst_ip"], GROUP.get(alert["family"], alert["family"]))
        w0 = int(alert["window_start"])
        inc = self.open.get(k)
        if inc is None:
            inc = {"incident_key": self._key(*k, w0), "dst_ip": k[0], "family": alert["family"], "start": w0, "end": w0 + window_s,
                   "windows": 0, "peak_flagged": 0, "peak_severity": "Low", "attack_types": {}, "detectors": [],
                   "status": "open", "_wins": set()}
            self.open[k] = inc
        inc["end"] = max(inc["end"], w0 + window_s)
        inc["start"] = min(inc["start"], w0)
        if w0 not in inc["_wins"]:
            inc["_wins"].add(w0)
            inc["windows"] += 1
        inc["peak_flagged"] = max(inc["peak_flagged"], int(alert["flagged"]))
        order = {"Low": 0, "Medium": 1, "High": 2}
        if order[alert["severity"]] > order[inc["peak_severity"]]:
            inc["peak_severity"] = alert["severity"]
        t = alert["attack_type"]
        inc["attack_types"][t] = inc["attack_types"].get(t, 0) + 1
        det = alert.get("detector", "model")
        if det == "model" and "model" not in inc["detectors"]:
            inc["family"] = alert["family"]          # the model names the family more precisely than the rate rule
        if det not in inc["detectors"]:
            inc["detectors"].append(det)
        alert["incident_key"] = inc["incident_key"]
        return inc

    @staticmethod
    def public(inc):
        """The incident as sent to the backend (without internal fields)."""
        return {k: v for k, v in inc.items() if not k.startswith("_")}

    def close_idle(self, now):
        """Close incidents with no alert for close_after_s seconds. Returns the closed ones."""
        closed = []
        for k in [k for k, inc in self.open.items() if now - inc["end"] >= self.close_after_s]:
            inc = self.open.pop(k)
            inc["status"] = "closed"
            closed.append(inc)
        return closed

    def close_all(self):
        out = []
        for k in list(self.open):
            inc = self.open.pop(k)
            inc["status"] = "closed"
            out.append(inc)
        return out
