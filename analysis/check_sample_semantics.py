"""usage: python check_sample_semantics.py
Reads training_sample.csv / external_test_sample.csv (20 features + Label)."""
import sys
from pathlib import Path
import numpy as np
import pandas as pd

PROJECT = Path(r"C:\Users\GoldenTech\Desktop\Github_DDoS_IDS_Project")  # عدّل إن لزم
SIX = [124, 186, 187, 188, 189, 190]


def find(name):
    for d in [Path.cwd(), PROJECT, PROJECT / "legacy"]:
        if (d / name).is_file():
            return d / name
    return None


def pct(a, b):
    return f"{a} / {b} ({100 * a / b:.2f}%)" if b else f"{a} / 0"


def analyse(title, df):
    print("\n" + "=" * 70)
    print(title, df.shape)
    print("=" * 70)
    df = df.copy()
    df.columns = df.columns.str.strip()
    df["Label"] = df["Label"].astype(str).str.strip()
    for c in df.columns:
        if c != "Label":
            df[c] = pd.to_numeric(df[c], errors="coerce")
    df["n"] = df["Total Fwd Packets"] + df["Total Backward Packets"]
    df["zero_dur"] = df["Flow Duration"] == 0
    tcp = df["Protocol"] == 6

    print("\n-- Labels")
    print(df["Label"].value_counts().to_string())

    print("\n-- zero-duration rows: label x protocol")
    print(pd.crosstab(df.loc[df.zero_dur, "Label"],
                      df.loc[df.zero_dur, "Protocol"]).to_string())

    print("\n-- single-packet TCP rows (n==1): label counts")
    s1 = df[tcp & (df.n == 1)]
    print(s1["Label"].value_counts().to_string() if len(s1) else "none")

    print("\n-- TCP rows: SYN / ACK flag count distribution (top 8)")
    t = df[tcp]
    for col in ["SYN Flag Count", "ACK Flag Count"]:
        print(f"{col}:")
        print(t[col].value_counts().head(8).to_string())
    print("TCP rows where ACK count == packets:",
          pct(int((t["ACK Flag Count"] == t["n"]).sum()), len(t)))
    print("TCP rows where ACK count <= 1      :",
          pct(int((t["ACK Flag Count"] <= 1).sum()), len(t)))
    print("TCP rows where ACK count > 1       :",
          pct(int((t["ACK Flag Count"] > 1).sum()), len(t)))
    print("max ACK count / max packets:",
          t["ACK Flag Count"].max(), "/", t["n"].max())

    print("\n-- Packet Length Mean: first-packet duplication test")
    pm = df["Packet Length Mean"]
    tot = df["Total Length of Fwd Packets"] + df["Total Length of Bwd Packets"]
    f = df["Total Length of Fwd Packets"]
    ok = (df["Total Fwd Packets"] == 1) & (df.n >= 2) & np.isfinite(pm)
    h0 = tot / df.n
    h1 = (tot + f) / (df.n + 1)
    mm = ok & ((h0 - h1).abs() > 0.05)
    a0 = int((mm & ((pm - h0).abs() < 0.01)).sum())
    a1 = int((mm & ((pm - h1).abs() < 0.01)).sum())
    print("testable rows:", int(mm.sum()))
    print("match plain mean (H0):", a0)
    print("match first-dup  (H1):", a1)
    for proto, g in df[mm].groupby("Protocol"):
        gm0 = int(((g["Packet Length Mean"] - (g["Total Length of Fwd Packets"] + g["Total Length of Bwd Packets"]) / g.n).abs() < 0.01).sum())
        print(f"  protocol {int(proto)}: rows={len(g)}, H0 matches={gm0}")
    return df


train_p = find("training_sample.csv")
test_p = find("external_test_sample.csv")
if train_p is None:
    sys.exit("ERROR: training_sample.csv not found. Edit PROJECT.")
print("train:", train_p)
train = analyse("TRAINING SAMPLE", pd.read_csv(train_p, low_memory=False))
if test_p is not None:
    print("test :", test_p)
    analyse("EXTERNAL TEST SAMPLE", pd.read_csv(test_p, low_memory=False))

# exact-match lookup for the six single-packet FA flows
rep_p = find("flow_predictions_v4_report.csv")
if rep_p is not None:
    rep = pd.read_csv(rep_p)
    six = rep[rep["Flow ID"].isin(SIX)]
    keys = {"Protocol": "Protocol", "Total Fwd Packets": "F: Total Fwd Packets",
            "Total Backward Packets": "F: Total Backward Packets",
            "Total Length of Fwd Packets": "F: Total Length of Fwd Packets",
            "Total Length of Bwd Packets": "F: Total Length of Bwd Packets",
            "SYN Flag Count": "F: SYN Flag Count",
            "ACK Flag Count": "F: ACK Flag Count"}
    print("\n" + "=" * 70)
    print("EXACT-MATCH LOOKUP IN TRAINING FOR THE SIX FLOWS")
    print("=" * 70)
    for _, r in six.iterrows():
        m = train["Flow Duration"] == 0 if r["F: Flow Duration"] == 0 else train["Flow Duration"] > 0
        for tc, rc in keys.items():
            m &= train[tc] == r[rc]
        print(f"\nFlow {int(r['Flow ID'])} predicted {r['Prediction']}: "
              f"{int(m.sum())} identical-profile training rows")
        if m.sum():
            print(train.loc[m, "Label"].value_counts().head(6).to_string())
else:
    print("\n(flow_predictions_v4_report.csv not found: run link_predictions.py first "
          "to enable the exact-match lookup.)")