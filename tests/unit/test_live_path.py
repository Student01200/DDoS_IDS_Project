"""Phase 2 of the completion plan: the cases where a real attack used to give no alert or a late one."""
import json

import numpy as np
import pytest
from scapy.all import IP, TCP, UDP, Raw

from ddos_sentry import detection as core
from ddos_sentry.detection import model_bundle
from ddos_sentry.detection.incidents import IncidentTracker
from ddos_sentry.detection.volumetric import VolumetricRule, VolumetricSettings
from ddos_sentry.features import extractor as v5
from ddos_sentry.features import profiles
from ddos_sentry.sensor import main as sn

VICTIM = "192.168.56.10"


class Benign:
    classes_ = np.array(["BENIGN", "Syn"], dtype=object)

    def predict(self, X):
        return np.array(["BENIGN"] * len(X), dtype=object)


def sensor(**kw):
    det = core.Detector.with_model(Benign(), "live_v4")
    return sn.Sensor(det, core.Settings(window_s=10, min_flagged=10), "test@0", quiet_s=20.0, **kw)


def syn(ts, src, sport, dst=VICTIM, flags="S"):
    p = IP(src=src, dst=dst) / TCP(sport=sport, dport=80, flags=flags)
    p.time = ts
    return p


def run(s, packets, until):
    alerts, incidents = [], []
    nxt = None
    for p in packets:
        s.feed(p)
        if nxt is None:
            nxt = s.clock + 1
        if s.clock >= nxt:
            a, _ = s.tick()
            alerts += a
            incidents += s.take_incidents()
            nxt = s.clock + 1
    while s.clock < until:
        a, _ = s.tick(now=s.clock + 1)
        alerts += a
        incidents += s.take_incidents()
    return alerts, incidents


def test_spoofed_one_packet_syn_flood_raises_a_rule_alert():
    t0, rate = 1000.0, 3000           # 3000 SYN/s, every packet from a new source: all flows have ONE packet
    pk = [syn(t0 + i / rate, f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", 1024 + i % 60000) for i in range(rate * 8)]
    al, inc = run(sensor(), pk, t0 + 40)
    rule = [a for a in al if a["detector"] == "rule"]
    assert rule, "a spoofed SYN flood must be caught by the rate rule"
    a = rule[0]
    assert a["family"] == "TCP SYN flood" and a["model_version"] == "rule:volumetric@1" and a["flagged"] >= 1000
    assert a["sources"] > 1000 and a["dst_ip"] == VICTIM
    assert a["window_start"] <= t0 + 10, "first alert must cover the first seconds of the flood"
    assert len({i["incident_key"] for i in inc}) == 1
    keys = [(a["dst_ip"], a["window_start"], a["detector"]) for a in al]
    assert len(keys) == len(set(keys)), "one alert per destination, window and detector"


def test_single_long_flow_flood_is_alerted_within_20s():
    t0, rate = 2000.0, 2000           # one 5-tuple, 5 minutes, never pauses
    s = sensor()
    first_alert_clock = None
    nxt = t0 + 1
    for i in range(rate * 300):
        p = IP(src="10.0.0.9", dst=VICTIM) / UDP(sport=5555, dport=53) / Raw(b"x" * 40)
        p.time = t0 + i / rate
        s.feed(p)
        if s.clock >= nxt:
            a, _ = s.tick()
            if a and first_alert_clock is None:
                first_alert_clock = s.clock
                break
            nxt = s.clock + 1
    assert first_alert_clock is not None and first_alert_clock - t0 <= 20


def test_active_timeout_splits_long_flows():
    _, prof = profiles.get("live_v4")
    t = v5.FlowTable.from_profile(prof)
    for i in range(300):                          # 30 s of one flow at 10 packets/s
        t.add_packet(v5.Pkt(i, 17, ("10.0.0.1", 5000), (VICTIM, 53), 10, 100.0 + i / 10, 0, ""))
    t.finish()
    assert len(t.done) == 3 and {f.end_reason for f in t.done[:2]} == {"ACTIVE_TIMEOUT"}


def test_flow_table_memory_is_bounded_and_evictions_are_counted():
    t = v5.FlowTable(max_flows=100)
    for i in range(250):
        t.add_packet(v5.Pkt(i, 17, (f"10.0.{i // 250}.{i % 250}", 1000 + i), (VICTIM, 53), 10, 1.0 + i / 1000, 0, ""))
    assert len(t.active) == 100 and t.evictions == 150
    assert all(f.end_reason == "EVICTED" for f in t.done)         # evicted flows are still scored, not lost


def test_incident_merges_windows_and_closes_after_60s():
    tr = IncidentTracker(close_after_s=60)
    base = dict(dst_ip=VICTIM, family="UDP reflection", attack_type="NTP", flagged=50, severity="Low", detector="model")
    for w in range(0, 600, 10):                  # a 10-minute attack = 60 windows
        tr.add(dict(base, window_start=1000 + w), 10)
    tr.add(dict(base, window_start=1590, detector="rule", family="UDP flood", severity="High"), 10)
    assert len(tr.open) == 1
    inc = next(iter(tr.open.values()))
    assert inc["windows"] == 60 and inc["peak_severity"] == "High" and inc["family"] == "UDP reflection"
    assert set(inc["detectors"]) == {"model", "rule"}
    assert tr.close_idle(1600 + 59) == [] and len(tr.close_idle(1600 + 60)) == 1


def test_allowlist_suppresses_alerts():
    t0, rate = 1000.0, 3000
    pk = [syn(t0 + i / rate, f"10.1.{(i >> 8) & 255}.{i & 255}", 1024 + i % 60000) for i in range(rate * 6)]
    al, _ = run(sensor(allowlist=[VICTIM + "/32"]), pk, t0 + 40)
    assert al == []


def test_backscatter_is_not_an_attack_on_the_receiver():
    rule = VolumetricRule(VolumetricSettings(floor_pps=100, sustain_s=1))
    for i in range(500):                          # a server answering SYN-ACK at 500/s
        rule.add(v5.Pkt(i, 6, (VICTIM, 80), ("10.0.0.5", 1000 + i), 0, 5000.0 + i / 500, 0x12, "SA"))
    assert rule.close_seconds(5002) == []


def test_benign_rate_below_floor_is_quiet():
    rule = VolumetricRule()
    for i in range(600):                          # 600 packets/s < floor 1000
        rule.add(v5.Pkt(i, 17, ("10.0.0.5", 4000), (VICTIM, 53), 30, 7000.0 + i / 600, 0, ""))
    assert rule.close_seconds(7001) == []


def test_sensor_refuses_a_model_whose_card_does_not_match(tmp_path):
    d = tmp_path / "rf_x"
    d.mkdir()
    import joblib
    joblib.dump({"model": Benign(), "features": list(v5.FEATURES)}, d / "model.joblib")
    card = {"features": list(v5.FEATURES), "extraction_profile": {"name": "cic_v3", **profiles.get("cic_v3")[1]}}
    (d / "model_card.json").write_text(json.dumps(card))
    with pytest.raises(model_bundle.ModelCardError):
        model_bundle.load(d, expected_profile=profiles.get("live_v4"))
    assert model_bundle.load(d, expected_profile=profiles.get("cic_v3")).profile_name == "cic_v3"
    (d / "model_card.json").unlink()
    with pytest.raises(model_bundle.ModelCardError):
        model_bundle.load(d)                                       # no card, no start


def test_real_v3_model_card_loads():
    b = model_bundle.load("models/rf_v3", expected_profile=profiles.get("cic_v3"))
    assert b.version.startswith("rf_v3@") and b.profile["flag_mode"] == "csv"
