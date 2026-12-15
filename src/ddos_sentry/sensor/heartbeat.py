"""Every 30 s the sensor tells the backend it is alive (api/heartbeat.php): packets, flows, dropped packets, flow-table
evictions, model version. The dashboard shows "Sensor offline" after 90 s without a heartbeat."""
import json
import socket
import sys
import urllib.error
import urllib.request

INTERVAL_S = 30


def payload(sensor, dropped=0, mode="live"):
    st = sensor.stats
    return {"sensor_id": socket.gethostname()[:64] or "sensor", "packets": int(st.get("packets", 0)),
            "flows": int(st.get("flows", 0)), "dropped": int(dropped), "evictions": int(st.get("evictions", 0)),
            "model_version": sensor.model_version, "profile": getattr(getattr(sensor.det, "bundle", None), "profile_name", ""),
            "monitoring": bool(sensor.monitoring), "mode": mode}


def send(url, key, body, timeout=5):
    req = urllib.request.Request(url.rstrip("/") + "/heartbeat.php", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-Ingest-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 201
    except (urllib.error.URLError, OSError) as e:
        print("heartbeat not delivered:", getattr(e, "reason", e), file=sys.stderr)
        return False
