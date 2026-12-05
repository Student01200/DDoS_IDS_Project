"""usage: python eval_slice.py SLICE.pcap [--attacker 172.16.0.5] [--victim 192.168.50.4]
                              [--rst-mode ignore|close] [--fin-mode none|first] [--window 10]
Needs extract_flow_features_v5_modes.py in the same folder. Labels flows by IP pair (as CIC did),
runs the SAVED model, and reports detection / false alarms / window alerts."""
import argparse
import sys
from argparse import Namespace
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path.cwd()))
import extract_flow_features_v5_modes as v5  # noqa: E402

PROJECT = Path(r"C:\Users\GoldenTech\Desktop\Github_DDoS_IDS_Project")  # عدّل إن لزم

ap = argparse.ArgumentParser()
ap.add_argument("pcap")
ap.add_argument("--attacker", default="172.16.0.5")
ap.add_argument("--victim", default="192.168.50.4")
ap.add_argument("--rst-mode", default="ignore", choices=["ignore", "close"])
ap.add_argument("--fin-mode", default="none", choices=["none", "first"])
ap.add_argument("--window", type=int, default=10)
ap.add_argument("--swap-flags", action="store_true",
                help="WHAT-IF only: for TCP flows set ACK:=physical SYN presence and SYN:=0 (mimics CSV Syn rows)")
ap.add_argument("--round-us", action="store_true")
ap.add_argument("--flag-mode", default="binary", choices=["binary", "csv"])
a = ap.parse_args()
v5.ROUND_US = a.round_us

model_path = next((d / "random_forest_20_features.joblib" for d in [Path.cwd(), PROJECT, PROJECT / "legacy"]
                   if (d / "random_forest_20_features.joblib").is_file()), None)
if model_path is None:
    sys.exit("ERROR: random_forest_20_features.joblib not found (edit PROJECT)")
saved = joblib.load(model_path)
model, feats_list = saved["model"], list(saved["features"])

ns = Namespace(fin_mode=a.fin_mode, rst_mode=a.rst_mode, timeout_mode="idle",
               payload_mode="scapy", flag_mode=a.flag_mode, timeout=120.0)
flows, total, ignored = v5.extract(a.pcap, ns)
feats = pd.DataFrame([v5.features_for(f, a.flag_mode) for f in flows], columns=v5.FEATURES)
diag = pd.DataFrame([v5.diagnostics_for(i, f) for i, f in enumerate(flows)])
if diag.empty:
    sys.exit("no flows extracted")

if a.swap_flags and a.flag_mode == "binary":
    tcp = feats["Protocol"] == 6
    feats.loc[tcp, "ACK Flag Count"] = feats.loc[tcp, "SYN Flag Count"]
    feats.loc[tcp, "SYN Flag Count"] = 0
    print("!! WHAT-IF --swap-flags active: ACK:=SYN, SYN:=0 for TCP flows (not a real extraction mode)")
pred = model.predict(feats[feats_list])
rep = diag.copy()
rep["Prediction"] = pred
rep["Flagged"] = (rep["Prediction"] != "BENIGN").astype(int)
fwd = (rep["Source IP"] == a.attacker) & (rep["Destination IP"] == a.victim)
rev = (rep["Source IP"] == a.victim) & (rep["Destination IP"] == a.attacker)
rep["Truth"] = np.where(fwd | rev, "attack-pair", "other")
rep["Dir"] = np.where(fwd, "attacker->victim", np.where(rev, "victim->attacker", "-"))
rep["Scorable"] = (rep["Packet Count"] >= 2).astype(int)
out = f"slice_report_{Path(a.pcap).stem}{'_swap' if a.swap_flags else ''}{'_csvflags' if a.flag_mode == 'csv' else ''}.csv"
rep.to_csv(out, index=False)

print(f"\npackets: {total} | ignored: {ignored} | flows: {len(rep)} | scorable (>=2 pkts): {int(rep.Scorable.sum())}")
print(f"modes: rst={a.rst_mode} fin={a.fin_mode} | labels: IP pair {a.attacker} <-> {a.victim}")

for name, g in [("ATTACK-PAIR flows", rep[rep.Truth == "attack-pair"]),
                ("OTHER (background) flows", rep[rep.Truth == "other"])]:
    s = g[g.Scorable == 1]
    print("\n" + "=" * 70)
    print(f"{name}: {len(g)} | scorable: {len(s)}")
    if len(s):
        print(f"flagged as attack: {int(s.Flagged.sum())} / {len(s)}  ({s.Flagged.mean():.1%})")
        print("predicted classes:", s["Prediction"].value_counts().to_dict())
        if name.startswith("ATTACK"):
            for d, gg in s.groupby("Dir"):
                print(f"  {d}: flagged {int(gg.Flagged.sum())} / {len(gg)} ({gg.Flagged.mean():.1%})")

sc = rep[(rep.Scorable == 1) & (rep.Flagged == 1)].copy()
print("\n" + "=" * 70)
print(f"WINDOW ALERT SIMULATION ({a.window}s windows, flagged scorable flows per destination IP)")
if len(sc):
    sc["bucket"] = pd.to_datetime(sc["Start Time"], format="ISO8601").dt.floor(f"{a.window}s")
    g = sc.groupby(["Destination IP", "bucket"]).size().sort_values(ascending=False)
    print(g.head(5).to_string())
    for T in (3, 10, 30, 100):
        print(f"windows with >= {T:>3} flagged flows: {int((g >= T).sum())}")
else:
    print("no flagged scorable flows")
print("\nSaved:", out)
