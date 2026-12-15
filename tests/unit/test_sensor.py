"""Sensor logic tests with a stub model (no pcap, no network card). Run: python -m pytest tests/test_sensor.py"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import numpy as np
import pytest
from scapy.all import IP, UDP, Raw

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import extract_flow_features_v5_modes as v5
import ids_core as core
import sensor as sn


class StubModel:
    def __init__(self, label):
        self.label = label

    def predict(self, X):
        return np.array([self.label] * len(X), dtype=object)


def detector(label):
    d = core.Detector.__new__(core.Detector)
    d.model, d.features = StubModel(label), list(v5.FEATURES)
    core.configure_v5()
    return d


def pkt(t, src, sport, dst="192.168.50.4", dport=123, n=48):
    p = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(b"\x17" * n)
    p.time = t
    return p


def flood(sensor, start, flows, dst="192.168.50.4"):
    for i in range(flows):                       # 2 packets per flow -> scorable
        sensor.feed(pkt(start + i * 0.01, "172.16.0.5", 1000 + i, dst))
        sensor.feed(pkt(start + i * 0.01 + 0.001, "172.16.0.5", 1000 + i, dst))


def make(label="NTP", **kw):
    return sn.Sensor(detector(label), core.Settings(window_s=10, min_flagged=10), "stub@abc", quiet_s=2.0, **kw)


def test_alert_only_after_window_is_closed_and_has_evidence():
    s = make()
    flood(s, 1000.0, 30)
    al, _ = s.tick(now=1005.0)
    assert al == []                               # window 1000-1010 not finished yet
    al, tr = s.tick(now=1020.0)
    assert len(al) == 1
    a = al[0]
    assert (a["attack_type"], a["family"], a["flagged"], a["flows"]) == ("NTP", "UDP reflection", 30, 30)
    assert a["model_version"] == "stub@abc" and a["severity"] == "Low" and a["type_confidence"] == 1.0
    assert a["sources"] == 1 and a["packets"] == 60 and a["type_mix"] == {"NTP": 30}
    assert sum(t["pps"] for t in tr) == 60 and sum(t["flagged"] for t in tr) == 30
    assert s.tick(now=1100.0) == ([], [])         # decided windows are never re-emitted


def test_below_threshold_no_alert():
    s = make()
    flood(s, 1000.0, 9)
    al, _ = s.tick(now=1100.0)
    assert al == []


def test_benign_traffic_gives_traffic_rows_but_no_alert():
    s = make("BENIGN")
    flood(s, 1000.0, 50)
    al, tr = s.tick(now=1100.0)
    assert al == [] and sum(t["pps"] for t in tr) == 100 and sum(t["flagged"] for t in tr) == 0


def test_single_packet_flows_are_not_scored_as_attack():
    s = make()
    for i in range(40):
        s.feed(pkt(1000.0 + i * 0.01, "172.16.0.5", 2000 + i))
    al, _ = s.tick(now=1100.0)
    assert al == []


def test_severity_and_final_flush():
    s = make()
    flood(s, 1000.0, 150)
    al, _ = s.tick(final=True)
    assert len(al) == 1 and al[0]["severity"] == "Medium"


def test_two_destinations_two_alerts():
    s = make()
    flood(s, 1000.0, 20, "192.168.50.4")
    flood(s, 1000.5, 20, "192.168.50.1")
    al, _ = s.tick(final=True)
    assert sorted(a["dst_ip"] for a in al) == ["192.168.50.1", "192.168.50.4"]


def test_monitoring_off_collects_nothing_to_score():
    s = make()
    s.monitoring = False
    flood(s, 1000.0, 30)
    al, tr = s.tick(final=True)
    assert al == [] and s.stats["flows"] == 0


def test_shift_moves_timestamps():
    s = make(shift=1000.0)
    flood(s, 1000.0, 20)
    al, tr = s.tick(final=True)
    assert al[0]["window_start"] == 2000 and all(t["ts"] >= 2000 for t in tr)


def test_apply_remote_settings():
    s = make()
    sn.apply_remote(s, {"window_s": 20, "min_flagged": 3, "high_at": 500, "medium_at": 50, "conf_min": 0.9, "monitoring_enabled": 0})
    assert (s.s.window_s, s.s.min_flagged, s.s.high_at, s.s.medium_at, s.s.conf_min, s.monitoring) == (20, 3, 500, 50, 0.9, False)


# ---- outbox: nothing is lost when the backend is down --------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    status, seen = 201, []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Handler.seen.append((self.headers.get("X-Ingest-Key"), body))
        self.send_response(Handler.status)
        self.end_headers()
        self.wfile.write(b'{"error":"bad"}')

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    Handler.status, Handler.seen = 201, []
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


ALERT = {"window_start": 1, "dst_ip": "1.2.3.4", "attack_type": "NTP", "family": "UDP reflection", "type_confidence": 1.0,
         "severity": "Low", "flagged": 10, "flows": 10, "model_version": "m"}


def test_outbox_keeps_alerts_when_backend_down_and_resends(tmp_path):
    ob = sn.Outbox(tmp_path / "sp.jsonl")
    ob.add([ALERT], [{"ts": 1, "pps": 1.0, "flows": 1, "flagged": 0}])
    assert ob.send("http://127.0.0.1:9", "k", timeout=1) is False
    assert ob.pending() == (1, 1)
    ob2 = sn.Outbox(tmp_path / "sp.jsonl")          # "restart": alerts survive on disk
    assert ob2.pending()[0] == 1


def test_outbox_delivers_and_clears(tmp_path, server):
    ob = sn.Outbox(tmp_path / "sp.jsonl")
    ob.add([ALERT], [{"ts": 1, "pps": 1.0, "flows": 1, "flagged": 0}])
    assert ob.send(server, "secret") is True
    assert ob.pending() == (0, 0) and not (tmp_path / "sp.jsonl").exists()
    assert Handler.seen[0][0] == "secret" and Handler.seen[0][1]["alerts"][0]["dst_ip"] == "1.2.3.4"


def test_rejected_batch_is_not_retried_forever_and_is_kept(tmp_path, server):
    Handler.status = 400
    ob = sn.Outbox(tmp_path / "sp.jsonl")
    ob.add([ALERT], [])
    assert ob.send(server, "k") is True and ob.pending() == (0, 0)
    assert (tmp_path / "sp.jsonl.rejected").exists()


def test_server_error_keeps_data(tmp_path, server):
    Handler.status = 500
    ob = sn.Outbox(tmp_path / "sp.jsonl")
    ob.add([ALERT], [])
    assert ob.send(server, "k") is False and ob.pending()[0] == 1
