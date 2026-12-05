"""usage: python replay.py SLICE.pcap [--min-flagged 10] [--window 10] [--db ids.db] [--label NAME]
Runs the full detection chain on a pcap (same engine as live): flows -> saved model -> window alerts -> SQLite."""
import argparse
import sys
import time
import warnings
from argparse import Namespace
from pathlib import Path

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path.cwd()))
import pandas as pd
import ids_core as core
import extract_flow_features_v5_modes as v5

ap = argparse.ArgumentParser()
ap.add_argument("pcap")
ap.add_argument("--min-flagged", type=int, default=10)
ap.add_argument("--window", type=int, default=10)
ap.add_argument("--db", default=None)
ap.add_argument("--model", default="random_forest_v3.joblib")
a = ap.parse_args()

t0 = time.time()
det = core.Detector(a.model)
flows, total, ignored = v5.extract(a.pcap, Namespace(**core.PROFILE, flag_mode=core.FLAG_MODE))
df = det.score(flows)
s = core.Settings(window_s=a.window, min_flagged=a.min_flagged)
w, alerts = core.windows(df, s)
span = (df.end.max() - df.start.min()) if len(df) else 0
print(f"{Path(a.pcap).name}: packets {total} | flows {len(df)} | scorable {int(df.scorable.sum())} | span {span:.1f}s | "
      f"flagged flows {int(df.flagged.sum())} | processed in {time.time() - t0:.1f}s")
if len(w):
    print(f"windows with flagged flows: {len(w)} | ALERTS (>= {a.min_flagged} flagged to one destination in {a.window}s): {len(alerts)}")
    pd.set_option("display.width", 200)
    print(w.sort_values("flagged", ascending=False).head(6)[["dst_ip", "flagged", "flows", "share", "attack_type", "severity", "sources", "alert"]].to_string(index=False))
else:
    print("no flagged flows -> no alerts")
if a.db:
    st = core.Store(a.db)
    st.add_traffic(df)
    st.add_alerts(alerts, source=Path(a.pcap).name)
    print("saved to", a.db)
