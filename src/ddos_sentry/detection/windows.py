"""10-second windows: flagged flows to one destination in one window -> an alert with its evidence."""
import json
from collections import Counter
from dataclasses import dataclass

import pandas as pd

from ddos_sentry.schema import FAMILY


@dataclass
class Settings:
    window_s: int = 10          # alert window length
    min_flagged: int = 10       # flagged flows to one destination in one window -> alert (calibrated on slices)
    high_at: int = 1000
    medium_at: int = 100
    quiet_s: float = 20.0       # live: score a flow once it was idle this long (same default as the sensor)
    conf_min: float = 0.8       # top type must hold this share of flagged flows, else 'family (type uncertain)'

    def to_json(self):
        return json.dumps(self.__dict__)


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


def severity(n, s):
    return "High" if n >= s.high_at else "Medium" if n >= s.medium_at else "Low"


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
            "severity": severity(n, s),
            "alert": int(n >= s.min_flagged),
        })
    w = pd.DataFrame(rows)
    return w, (w[w.alert == 1].reset_index(drop=True) if len(w) else w)
