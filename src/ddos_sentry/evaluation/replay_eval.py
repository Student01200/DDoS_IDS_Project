"""Replay a labelled capture through the REAL sensor code and score what an operator sees.

Truth comes from the PCAP side (ddos_sentry.labelling.pcap_labels): a (destination, 10 s window) is an attack window
when at least one attack-labelled flow to that destination ends in it; its type is the majority attack label.
Scores: window recall/precision, type and family accuracy of alerts, detection latency (first attack packet -> the
sensor's clock when the first alert for that destination was emitted), and incidents per capture."""
from collections import Counter

import pandas as pd
from scapy.all import PcapReader

from ddos_sentry import detection as core
from ddos_sentry.labelling.csv_join import index_for
from ddos_sentry.labelling.pcap_labels import extract_labelled
from ddos_sentry.detection.incidents import GROUP
from ddos_sentry.features import profiles
from ddos_sentry.schema import FAMILY
from ddos_sentry.sensor.main import Sensor


def truth_windows(flows, labels, window_s):
    rows = [(f.destination[0], int(f.last // window_s * window_s), lab, f.first)
            for f, lab in zip(flows, labels) if lab not in (None, "BENIGN")]
    if not rows:
        return {}, None
    d = pd.DataFrame(rows, columns=["dst", "win", "label", "first"])
    truth = {(k[0], k[1]): g.label.value_counts().idxmax() for k, g in d.groupby(["dst", "win"])}
    return truth, float(d["first"].min())


def replay(detector, pcap, settings=None, volumetric=True):
    """Run the sensor on a pcap; returns (alerts with emit_clock, incidents, stats)."""
    s = Sensor(detector, settings or core.Settings(), detector.version, quiet_s=(settings or core.Settings()).quiet_s,
               volumetric=volumetric)
    alerts, incidents = [], {}
    nxt = None

    def collect(al):
        for a in al:
            a["emit_clock"] = s.clock
        alerts.extend(al)
        for i in s.take_incidents():
            incidents[i["incident_key"]] = i

    with PcapReader(str(pcap)) as rd:
        for pkt in rd:
            s.feed(pkt)
            if nxt is None:
                nxt = s.clock + 1
            if s.clock >= nxt:
                collect(s.tick()[0])
                nxt = s.clock + 1
    collect(s.tick(final=True)[0])
    return alerts, list(incidents.values()), dict(s.stats)


def score_capture(detector, cap, raw_dir, settings=None):
    from pathlib import Path
    settings = settings or core.Settings()
    path = Path(raw_dir) / cap["file"]
    # truth is built with ONE fixed profile (live_v4: flows end every <= 10 s), so models with different profiles are
    # scored against the same windows
    flows, labels, _ = extract_labelled(path, profiles.get("live_v4")[1], cap["method"], cap.get("attackers", ()),
                                        cap.get("label"), index_for(cap, raw_dir))
    truth, attack_start = truth_windows(flows, labels, settings.window_s)
    alerts, incidents, stats = replay(detector, path, settings)
    hit = {(a["dst_ip"], a["window_start"]) for a in alerts}
    tp_alerts = [a for a in alerts if (a["dst_ip"], a["window_start"]) in truth]
    type_ok = sum(a["attack_type"] == truth[(a["dst_ip"], a["window_start"])] for a in tp_alerts if a["detector"] == "model")
    model_tp = sum(1 for a in tp_alerts if a["detector"] == "model")
    fam = lambda k: FAMILY.get(truth[k], "Other")   # noqa: E731
    model_tp_alerts = [a for a in tp_alerts if a["detector"] == "model"]
    fam_ok = sum(a["family"] == fam((a["dst_ip"], a["window_start"])) for a in model_tp_alerts)
    rule_tp = [a for a in tp_alerts if a["detector"] == "rule"]
    rule_ok = sum(GROUP.get(a["family"], a["family"]) == GROUP.get(fam((a["dst_ip"], a["window_start"])), "?") for a in rule_tp)
    truth_fam = Counter(FAMILY.get(t, "Other") for t in truth.values()).most_common(1)[0][0] if truth else None
    inc_ok = sum(i["family"] == truth_fam for i in incidents)
    first_emit = min((a["emit_clock"] for a in tp_alerts), default=None)
    victims = Counter(k[0] for k in truth)
    return {
        "capture": cap["file"], "truth_type": Counter(truth.values()).most_common(1)[0][0] if truth else "BENIGN",
        "truth_windows": len(truth), "alerts": len(alerts),
        "alerts_by_detector": dict(Counter(a["detector"] for a in alerts)),
        "window_recall": round(sum(k in hit for k in truth) / len(truth), 3) if truth else None,
        "window_precision": round(len(tp_alerts) / len(alerts), 3) if alerts else None,
        "false_alarm_alerts": len(alerts) - len(tp_alerts),
        "family_accuracy_model_alerts": round(fam_ok / len(model_tp_alerts), 3) if model_tp_alerts else None,
        "protocol_accuracy_rule_alerts": round(rule_ok / len(rule_tp), 3) if rule_tp else None,
        "incident_family_correct": f"{inc_ok}/{len(incidents)}" if incidents else None,
        "type_accuracy_model_alerts": round(type_ok / model_tp, 3) if model_tp else None,
        "latency_s": round(first_emit - attack_start, 1) if (first_emit is not None and attack_start is not None) else None,
        "incidents": len(incidents), "incident_families": sorted({i["family"] for i in incidents}),
        "victims": len(victims), "packets": stats.get("packets", 0), "evictions": stats.get("evictions", 0),
        "duration_s": round(max(f.last for f in flows) - min(f.first for f in flows), 1) if flows else 0,
    }
