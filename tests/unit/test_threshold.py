"""Window-level threshold rule (rf_v6 on): benign (destination, 10 s) windows on val must raise no alert."""
import numpy as np
import pandas as pd

from ddos_sentry.training import choose_threshold_window


class Stub:
    classes_ = np.array(["BENIGN", "Syn"], dtype=object)

    def __init__(self, p):
        self.p = np.asarray(p)

    def predict_proba(self, X):
        return np.c_[1 - self.p, self.p]


def test_lowest_threshold_without_benign_window_alerts():
    # 12 benign flows to one destination in one window with attack probability 0.62 -> an alert below 0.65
    # 12 attack flows elsewhere with 0.8 (attack window: never counts as a false alarm)
    va = pd.DataFrame({"capture": "c", "dst_ip": ["10.0.0.1"] * 12 + ["10.0.0.2"] * 12,
                       "end": [5.0] * 24, "Label": ["BENIGN"] * 12 + ["Syn"] * 12})
    thr, scan = choose_threshold_window(Stub([0.62] * 12 + [0.8] * 12), va[[]], va)
    assert thr == 0.65 and scan[0] == {"threshold": 0.5, "benign_window_alerts": 1}
