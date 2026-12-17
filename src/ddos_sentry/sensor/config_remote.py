"""Thresholds come from the web settings page (api/sensor_config.php); the sensor re-reads them every 30 s."""
import json
import urllib.request


def fetch_settings(url, key, timeout=5):
    req = urllib.request.Request(url.rstrip("/") + "/sensor_config.php", headers={"X-Ingest-Key": key})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())["settings"]


def apply_remote(sensor, cfg):
    s = sensor.s
    for k in ("window_s", "min_flagged", "high_at", "medium_at"):
        if k in cfg:
            setattr(s, k, int(cfg[k]))
    if "conf_min" in cfg:
        s.conf_min = float(cfg["conf_min"])
    sensor.monitoring = bool(int(cfg.get("monitoring_enabled", 1)))
