"""ids_core.py - detection engine used by BOTH replay (pcap) and live capture.
Profile "cic" = the extraction settings that matched the official CICDDoS2019 CSV in our tests:
  rst ignore, fin none, idle timeout 120 s, integer-microsecond times, CSV flag convention (SYN=0, ACK=SYN present).
Per-flow ML prediction (saved Random Forest, never modified here) -> window alerting per destination IP.
The model is never retrained or changed by this module."""
import json
import sqlite3
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import extract_flow_features_v5_modes as v5

PROFILE = dict(fin_mode="none", rst_mode="ignore", timeout_mode="idle", payload_mode="scapy", timeout=120.0)
FLAG_MODE = "csv"


def configure_v5():
    v5.ROUND_US = True


@dataclass
class Settings:
    window_s: int = 10          # alert window length
    min_flagged: int = 10       # flagged flows to one destination in one window -> alert (calibrated on slices)
    high_at: int = 1000
    medium_at: int = 100
    quiet_s: float = 2.0        # live: score a flow snapshot once it was idle this long
    conf_min: float = 0.8       # top type must hold this share of flagged flows, else 'family (type uncertain)'

    def to_json(self):
        return json.dumps(self.__dict__)


class Detector:
    def __init__(self, model_path="random_forest_v3.joblib"):
        configure_v5()
        saved = joblib.load(model_path)
        self.model, self.features = saved["model"], list(saved["features"])
        if self.features != v5.FEATURES:
            raise ValueError("model features differ from extractor FEATURES")

    def score(self, flows):
        """flows: list of v5.Flow. Returns DataFrame (one row per flow) incl. Prediction/Flagged/Scorable."""
        if not flows:
            return pd.DataFrame()
        X = pd.DataFrame([v5.features_for(f, FLAG_MODE) for f in flows], columns=v5.FEATURES)
        n = np.array([len(f.all_len) for f in flows])
        pred = np.array(["BENIGN"] * len(flows), dtype=object)
        ok = n >= 2                      # single-packet flows are kept but not scored (not in training data)
        if ok.any():
            Xs = X[ok].replace([np.inf, -np.inf], np.nan).fillna(0)
            pred[ok] = self.model.predict(Xs[self.features])
        d = pd.DataFrame({
            "flow_id": [f.flow_id for f in flows],
            "src_ip": [f.source[0] for f in flows], "src_port": [f.source[1] for f in flows],
            "dst_ip": [f.destination[0] for f in flows], "dst_port": [f.destination[1] for f in flows],
            "proto": [f.proto for f in flows], "start": [f.first for f in flows], "end": [f.last for f in flows],
            "packets": n, "scorable": ok.astype(int), "prediction": pred,
        })
        d["flagged"] = ((d.prediction != "BENIGN") & (d.scorable == 1)).astype(int)
        return d


FAMILY = {"DNS": "UDP reflection", "LDAP": "UDP reflection", "MSSQL": "UDP reflection", "NTP": "UDP reflection",
          "NetBIOS": "UDP reflection", "SNMP": "UDP reflection", "SSDP": "UDP reflection", "TFTP": "UDP reflection",
          "Portmap": "UDP reflection", "UDP": "UDP flood", "UDPLag": "UDP flood", "Syn": "TCP SYN flood",
          "WebDDoS": "Application-layer"}


def describe(cls, conf_min):
    """cls = Counter(prediction) of flagged flows -> (display type, family, top type, confidence)."""
    total = sum(cls.values())
    top, top_n = cls.most_common(1)[0]
    fam_counts = Counter()
    for k, v in cls.items():
        fam_counts[FAMILY.get(k, "Other")] += v
    family = fam_counts.most_common(1)[0][0]
    conf = top_n / total
    shown = top if conf >= conf_min else f"{family} (type uncertain)"
    return shown, family, top, round(conf, 3)


def windows(df, s: Settings):
    """Aggregate flagged flows per (destination, window). Returns (all_windows_df, alerts_df)."""
    if df.empty:
        return pd.DataFrame(), pd.DataFrame()
    df = df.copy()
    df["win"] = (df["end"] // s.window_s * s.window_s).astype(int)
    rows = []
    for (dst, w), g in df.groupby(["dst_ip", "win"]):
        fl = g[g.flagged == 1]
        if fl.empty:
            continue
        cnt = Counter(fl.prediction)
        cls = cnt.most_common()
        shown, family, top, conf = describe(cnt, s.conf_min)
        n = len(fl)
        rows.append({
            "window_start": int(w), "dst_ip": dst, "flagged": n, "flows": len(g),
            "share": round(n / len(g), 3), "attack_type": shown, "family": family, "top_type": top, "type_confidence": conf,
            "type_mix": json.dumps(dict(cls[:4])), "sources": int(fl.src_ip.nunique()),
            "packets": int(fl.packets.sum()),
            "severity": "High" if n >= s.high_at else "Medium" if n >= s.medium_at else "Low",
            "alert": int(n >= s.min_flagged),
        })
    w = pd.DataFrame(rows)
    return w, (w[w.alert == 1].reset_index(drop=True) if len(w) else w)


SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, window_start INTEGER, dst_ip TEXT,
  attack_type TEXT, severity TEXT, flagged INTEGER, flows INTEGER, share REAL, sources INTEGER, packets INTEGER,
  type_mix TEXT, family TEXT, type_confidence REAL, source TEXT, status TEXT DEFAULT 'Flagged');
CREATE TABLE IF NOT EXISTS traffic(ts INTEGER PRIMARY KEY, pps REAL, flows INTEGER, flagged INTEGER);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw_hash TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS flow_log(id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER, line TEXT);
"""


class Store:
    def __init__(self, path="ids.db"):
        self.con = sqlite3.connect(path, check_same_thread=False)
        self.con.executescript(SCHEMA)

    def add_alerts(self, alerts, source="replay"):
        for _, a in alerts.iterrows():
            self.con.execute(
                "INSERT INTO alerts(ts,window_start,dst_ip,attack_type,severity,flagged,flows,share,sources,packets,type_mix,family,type_confidence,source)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (a.window_start, a.window_start, a.dst_ip, a.attack_type, a.severity, int(a.flagged), int(a.flows),
                 float(a.share), int(a.sources), int(a.packets), a.type_mix, a.family, float(a.type_confidence), source))
        self.con.commit()

    def add_traffic(self, df):
        if df.empty:
            return
        t = df.assign(sec=df.end.astype(int)).groupby("sec").agg(pps=("packets", "sum"), flows=("flow_id", "size"),
                                                                  flagged=("flagged", "sum")).reset_index()
        self.con.executemany("INSERT OR REPLACE INTO traffic VALUES(?,?,?,?)",
                             [(int(r.sec), float(r.pps), int(r.flows), int(r.flagged)) for r in t.itertuples()])
        self.con.commit()

    def get_settings(self):
        s = Settings()
        for k, v in self.con.execute("SELECT key,value FROM settings"):
            if hasattr(s, k):
                setattr(s, k, type(getattr(s, k))(float(v)) if isinstance(getattr(s, k), (int, float)) else v)
        return s

    def set_settings(self, **kw):
        for k, v in kw.items():
            self.con.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v)))
        self.con.commit()
