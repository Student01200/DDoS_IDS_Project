"""Per-flow scoring with the saved model. Used by BOTH replay (pcap) and live capture.
Profile "cic" = the extraction settings that matched the official CICDDoS2019 CSV in our tests:
  rst ignore, fin none, idle timeout 120 s, integer-microsecond times, CSV flag convention (SYN=0, ACK=SYN present).
The model is only loaded, never retrained or changed here. (History: this was ids_core.py; its SQLite Store
duplicated the PHP backend and was removed.)"""
import joblib
import numpy as np
import pandas as pd

from ddos_sentry.features import extractor as v5

PROFILE = dict(fin_mode="none", rst_mode="ignore", timeout_mode="idle", payload_mode="scapy", timeout=120.0)
FLAG_MODE = "csv"
DEFAULT_MODEL = "models/rf_v3/model.joblib"


def configure_v5():
    v5.ROUND_US = True


class Detector:
    def __init__(self, model_path=DEFAULT_MODEL):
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
