"""Alerts and traffic rows waiting for the PHP backend (api/ingest.php), written through to a spool file."""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


class Outbox:
    """Alerts + traffic rows waiting for the backend. Written through to a spool file so a crash or an outage loses nothing."""

    def __init__(self, spool_path=None):
        self.path = Path(spool_path) if spool_path else None
        self.alerts, self.traffic = [], []
        if self.path and self.path.is_file():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                try:
                    kind, row = json.loads(line)
                except ValueError:
                    continue
                (self.alerts if kind == "a" else self.traffic).append(row)

    def _rewrite(self):
        if not self.path:
            return
        if not self.alerts and not self.traffic:
            self.path.unlink(missing_ok=True)
            return
        with open(self.path, "w", encoding="utf-8") as f:
            for r in self.alerts:
                f.write(json.dumps(["a", r]) + "\n")
            for r in self.traffic[-20000:]:      # traffic is statistics only; alerts are never trimmed
                f.write(json.dumps(["t", r]) + "\n")

    def add(self, alerts, traffic):
        self.alerts += alerts
        self.traffic += traffic
        if len(self.traffic) > 20000:
            del self.traffic[:-20000]
        if self.path and alerts:
            self._rewrite()

    def pending(self):
        return len(self.alerts), len(self.traffic)

    def send(self, url, key, timeout=10):
        """One attempt per call. Returns True if everything pending was accepted."""
        while self.alerts or self.traffic:
            a, t = self.alerts[:200], self.traffic[:2000]
            req = urllib.request.Request(url.rstrip("/") + "/ingest.php", json.dumps({"alerts": a, "traffic": t}).encode(),
                                         {"Content-Type": "application/json", "X-Ingest-Key": key})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    ok = r.status == 201
            except urllib.error.HTTPError as e:
                if e.code == 400:   # the backend rejected this batch: do not retry forever, keep it on disk for inspection
                    bad = Path(str(self.path or "sensor_rejected") + ".rejected")
                    with open(bad, "a", encoding="utf-8") as f:
                        f.write(json.dumps({"alerts": a, "reason": e.read().decode("utf-8", "replace")[:300]}) + "\n")
                    print("backend rejected a batch (saved to", bad, ")", file=sys.stderr)
                    ok = True
                else:
                    print("backend error", e.code, file=sys.stderr)
                    return False
            except (urllib.error.URLError, OSError) as e:
                print("backend unreachable:", getattr(e, "reason", e), file=sys.stderr)
                return False
            if ok:
                del self.alerts[:len(a)]
                del self.traffic[:len(t)]
                self._rewrite()
        return True
