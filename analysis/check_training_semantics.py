"""usage: python check_training_semantics.py file1.csv [file2.csv ...]"""
import sys
from collections import Counter
import numpy as np
import pandas as pd

FEATURES = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow IAT Mean", "Packet Length Mean", "SYN Flag Count", "ACK Flag Count",
    "Protocol", "Fwd Packets/s", "Bwd Packets/s", "Fwd Packet Length Mean",
    "Bwd Packet Length Mean", "Fwd Packet Length Std", "Bwd Packet Length Std",
    "Flow IAT Std", "Flow IAT Max", "Fwd IAT Mean", "Bwd IAT Mean"]
EXTRA = ["Flow Packets/s", "FIN Flag Count", "RST Flag Count",
         "Fwd Packet Length Min", "Destination Port", "Label"]
COLS = FEATURES + EXTRA
CAP_PER_LABEL = 20000
CHUNK = 500_000
SEED = 42


def kind(s):
    s = pd.to_numeric(s, errors="coerce")
    out = np.where(np.isinf(s), "inf", np.where(s.isna(), "nan",
                   np.where(s == 0, "zero", "finite")))
    return pd.Series(out, index=s.index)


# ضع هنا مسارات ملفات التدريب الأصلية (CICDDoS2019) على جهازك.
# يُستخدم هذا الترتيب إن شغّلت السكربت بدون وسائط (مثل Code Runner).
from pathlib import Path

# ضع هنا مجلد ملفات CICDDoS2019 CSV (المجلد الذي فيه ملفات 01-12)
DATA_DIR = Path(r"C:\Users\GoldenTech\Desktop\Github_DDoS_IDS_Project")   # عدّل هذا المسار

if sys.argv[1:]:
    paths = sys.argv[1:]
else:
    paths = sorted(str(p) for p in DATA_DIR.rglob("*.csv"))

print("Files found:", len(paths))
for p in paths:
    print("  ", p)
if not paths:
    sys.exit("ERROR: no CSV files found. Check DATA_DIR.")

C = Counter()
samples = []
for path in paths:
    for k, ch in enumerate(pd.read_csv(path, chunksize=CHUNK, low_memory=False)):
        ch.columns = ch.columns.str.strip()
        have = [c for c in COLS if c in ch.columns]
        ch = ch[have].copy()
        for c in have:
            if c != "Label":
                ch[c] = pd.to_numeric(ch[c], errors="coerce")
        ch["Label"] = ch["Label"].astype(str).str.strip()
        C["rows"] += len(ch)

        # --- zero-duration rows and how Packets/s looks there
        z = ch["Flow Duration"] == 0
        C["zero_duration"] += int(z.sum())
        for col in ["Fwd Packets/s", "Bwd Packets/s", "Flow Packets/s"]:
            if col in ch:
                for kk, v in kind(ch.loc[z, col]).value_counts().items():
                    C[f"dur0 {col}: {kk}"] += int(v)
                for kk, v in kind(ch[col]).value_counts().items():
                    C[f"all {col}: {kk}"] += int(v)
        for lab, v in ch.loc[z, "Label"].value_counts().items():
            C[f"dur0 label: {lab}"] += int(v)
        for lab, v in ch["Label"].value_counts().items():
            C[f"label: {lab}"] += int(v)

        # --- TCP flag semantics (is the flow cut at first FIN / first RST?)
        t = ch[ch["Protocol"] == 6]
        if "FIN Flag Count" in t:
            C["tcp rows"] += len(t)
            C["tcp FIN==0"] += int((t["FIN Flag Count"] == 0).sum())
            C["tcp FIN==1"] += int((t["FIN Flag Count"] == 1).sum())
            C["tcp FIN>=2"] += int((t["FIN Flag Count"] >= 2).sum())
            C["tcp RST>=1"] += int((t["RST Flag Count"] >= 1).sum())
            C["tcp RST>=2"] += int((t["RST Flag Count"] >= 2).sum())
        # --- padding hint: min fwd payload on TCP rows
        if "Fwd Packet Length Min" in t:
            for v, n in t["Fwd Packet Length Min"].value_counts().head(8).items():
                C[f"tcp FwdLenMin={v:g}"] += int(n)

        # --- Packet Length Mean: first-packet duplication test
        n = ch["Total Fwd Packets"] + ch["Total Backward Packets"]
        tot = ch["Total Length of Fwd Packets"] + ch["Total Length of Bwd Packets"]
        pm = ch["Packet Length Mean"]
        m = (ch["Total Fwd Packets"] == 1) & (n >= 2) & pm.notna() & np.isfinite(pm)
        f = ch["Total Length of Fwd Packets"]          # == first packet length
        h0 = tot / n                                    # plain mean
        h1 = (tot + f) / (n + 1)                        # first packet counted twice
        diff = (h0 - h1).abs() > 0.05                   # only rows where H0 != H1
        mm = m & diff
        C["PLM testable rows"] += int(mm.sum())
        C["PLM matches plain mean (H0)"] += int((mm & ((pm - h0).abs() < 0.01)).sum())
        C["PLM matches first-dup (H1)"] += int((mm & ((pm - h1).abs() < 0.01)).sum())

        # --- stratified sample
        for lab, g in ch.groupby("Label"):
            samples.append(g.sample(n=min(len(g), CAP_PER_LABEL // 4),
                                    random_state=SEED + k))

print("\n=== SUMMARY ===")
for key in sorted(C):
    print(f"{key}: {C[key]}")

s = pd.concat(samples, ignore_index=True)
s = pd.concat([g.sample(n=min(len(g), CAP_PER_LABEL), random_state=SEED)
               for _, g in s.groupby("Label")], ignore_index=True)
s.to_csv("training_sample_diag.csv", index=False)
print("\nSaved training_sample_diag.csv", s.shape)
print(s["Label"].value_counts().to_string())