"""Per-flow scoring with the saved model. Used by BOTH replay (pcap) and live capture.
Profile "cic" = the extraction settings that matched the official CICDDoS2019 CSV in our tests:
  rst ignore, fin none, idle timeout 120 s, integer-microsecond times, CSV flag convention (SYN=0, ACK=SYN present).
The model is only loaded, never retrained or changed here. (History: this was ids_core.py; its SQLite Store
duplicated the PHP backend and was removed.)"""
import numpy as np
import pandas as pd

from ddos_sentry.features import extractor as v5

PROFILE = dict(fin_mode="none", rst_mode="ignore", timeout_mode="idle", payload_mode="scapy", timeout=120.0)
FLAG_MODE = "csv"
DEFAULT_MODEL = "models/rf_v3/model.joblib"


def configure_v5():
    v5.ROUND_US = True       # legacy helper (cic_v3 rounds to whole microseconds); Detector applies its profile itself


class Detector:
    """model: a model folder/file (checked against its model card) or an already loaded Bundle.
    profile: (name, dict) the caller runs with; None = take it from config/extraction.yaml."""

    def __init__(self, model=DEFAULT_MODEL, profile=None):
        from ddos_sentry.detection import model_bundle
        from ddos_sentry.features import profiles
        if isinstance(model, model_bundle.Bundle):
            b = model
        else:
            b = model_bundle.load(model, expected_profile=profile if profile is not None else profiles.from_config())
        self.bundle, self.model, self.features = b, b.model, list(b.features)
        self.profile, self.threshold, self.version = b.profile, b.threshold, b.version
        v5.apply_profile(self.profile)

    @classmethod
    def with_model(cls, model, profile_name="cic_v3", threshold=None):
        """For tests and experiments: wrap any object with predict()/predict_proba() without a model file."""
        from ddos_sentry.features import profiles
        d = cls.__new__(cls)
        d.bundle, d.model, d.features = None, model, list(v5.FEATURES)
        d.profile = profiles.get(profile_name)[1]
        d.threshold, d.version = threshold, "test@0"
        v5.apply_profile(d.profile)
        return d

    def _predict(self, Xs):
        if self.threshold is None:
            return self.model.predict(Xs), None
        proba = self.model.predict_proba(Xs)
        classes = np.asarray(self.model.classes_, dtype=object)
        benign = list(classes).index("BENIGN")
        p_attack = 1.0 - proba[:, benign]
        masked = proba.copy()
        masked[:, benign] = -1.0
        top = classes[masked.argmax(axis=1)]
        return np.where(p_attack >= self.threshold, top, "BENIGN"), p_attack

    def score(self, flows):
        """flows: list of v5.Flow. Returns DataFrame (one row per flow) incl. Prediction/Flagged/Scorable."""
        if not flows:
            return pd.DataFrame()
        prof = getattr(self, "profile", None) or {"flag_mode": FLAG_MODE, "first_packet_twice": True, "min_packets": 2}
        X = pd.DataFrame([v5.features_for(f, prof) for f in flows], columns=v5.FEATURES)
        n = np.array([len(f.all_len) for f in flows])
        pred = np.array(["BENIGN"] * len(flows), dtype=object)
        ok = n >= prof.get("min_packets", 2)   # cic_v3: single-packet flows are not scored (not in its training data)
        if ok.any():
            Xs = X[ok].replace([np.inf, -np.inf], np.nan).fillna(0)
            pred[ok] = self._predict(Xs[self.features])[0]
        d = pd.DataFrame({
            "flow_id": [f.flow_id for f in flows],
            "src_ip": [f.source[0] for f in flows], "src_port": [f.source[1] for f in flows],
            "dst_ip": [f.destination[0] for f in flows], "dst_port": [f.destination[1] for f in flows],
            "proto": [f.proto for f in flows], "start": [f.first for f in flows], "end": [f.last for f in flows],
            "packets": n, "scorable": ok.astype(int), "prediction": pred,
        })
        d["flagged"] = ((d.prediction != "BENIGN") & (d.scorable == 1)).astype(int)
        return d
