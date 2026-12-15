"""usage: python align_with_csv.py SLICE.pcap OFFICIAL.csv [--rst-mode ignore|close] [--fin-mode none|first]
                                   [--tol 2.0] [--offset SECONDS]
Matches V5 flows from the PCAP slice to rows of the OFFICIAL CICDDoS2019 CSV (5-tuple + start time),
then (1) compares the 20 model features row by row, (2) shows which PHYSICAL TCP flag each CSV flag
column follows. OFFICIAL.csv = any CSV with Timestamp, Source/Destination IP/Port, Protocol columns
(training_sample.csv / external_test_sample.csv are fine; a bigger slice of the real CSV is better).
Timestamps are handled in UTC: PCAP epoch = CSV time + offset (default: auto-detect among 0/1/2/3 h)."""
import argparse
import sys
from argparse import Namespace
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path.cwd()))
import extract_flow_features_v5_modes as v5  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("pcap")
ap.add_argument("csv")
ap.add_argument("--rst-mode", default="ignore", choices=["ignore", "close"])
ap.add_argument("--fin-mode", default="none", choices=["none", "first"])
ap.add_argument("--tol", type=float, default=2.0, help="start-time tolerance, seconds")
ap.add_argument("--offset", type=float, default=None, help="seconds to add to CSV time to get PCAP UTC")
ap.add_argument("--round-us", action="store_true")
a = ap.parse_args()
v5.ROUND_US = a.round_us

ns = Namespace(fin_mode=a.fin_mode, rst_mode=a.rst_mode, timeout_mode="idle",
               payload_mode="scapy", flag_mode="binary", timeout=120.0)
flows, total, ignored = v5.extract(a.pcap, ns)
if not flows:
    sys.exit("no flows extracted")
t0 = min(f.first for f in flows)
t1 = max(f.last for f in flows)
print(f"PCAP: {total} packets, {len(flows)} flows, epoch {t0:.0f} .. {t1:.0f} (UTC)")

df = pd.read_csv(a.csv, low_memory=False)
df.columns = [c.strip() for c in df.columns]
need = ["Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]
miss = [c for c in need if c not in df.columns]
if miss:
    sys.exit(f"CSV lacks columns: {miss}")
ts_naive = pd.to_datetime(df["Timestamp"], errors="coerce")
df["_t"] = (ts_naive - pd.Timestamp("1970-01-01")).dt.total_seconds()  # naive time read as UTC epoch
df = df.dropna(subset=["_t"])
idx = defaultdict(list)
for i, r in enumerate(zip(df["Source IP"], df["Source Port"], df["Destination IP"],
                          df["Destination Port"], df["Protocol"], df["_t"])):
    idx[(r[0], int(r[1]), r[2], int(r[3]), int(r[4]))].append((r[5], i))


def match_all(off):
    pairs = []
    for f in flows:
        k = (f.source[0], f.source[1], f.destination[0], f.destination[1], f.proto)
        best = None
        for t, i in idx.get(k, []):
            d = abs(f.first - (t + off))
            if d <= a.tol and (best is None or d < best[0]):
                best = (d, i)
        if best:
            pairs.append((f, best[1], best[0]))
    return pairs


offs = [a.offset] if a.offset is not None else [0, 3600, 7200, 10800, -3600, -7200, -10800]
res = {o: match_all(o) for o in offs}
off = max(res, key=lambda o: len(res[o]))
pairs = res[off]
print(f"CSV rows in file: {len(df)} | chosen offset: {off/3600:+.1f} h | matched flows: {len(pairs)}"
      f" (tolerance {a.tol}s)  [matches per offset: { {o/3600: len(p) for o, p in res.items()} }]")
if not pairs:
    sys.exit("No flow matched. Check the CSV covers this slice's time range (CSV local time = UTC - 3h) and IPs.")

# ---------- 1. feature comparison ----------
rows = []
for f, i, d in pairs:
    mine = v5.features_for(f, "binary")
    rows.append((f, i, d, mine))
print("\n" + "=" * 70 + "\n1) FEATURE AGREEMENT (V5 vs official CSV, matched rows)")
print(f"{'feature':32s} {'equal(1e-3 rel)':>16s}  {'example V5 -> CSV (first mismatch)'}")
for c in v5.FEATURES:
    if c not in df.columns:
        print(f"{c:32s} {'(not in csv)':>16s}")
        continue
    ok, ex = 0, None
    for f, i, d, mine in rows:
        cv = float(df.iloc[i][c]) if np.isfinite(float(df.iloc[i][c])) else np.inf
        mv = float(mine[c])
        if np.isclose(mv, cv, rtol=1e-3, atol=1e-3):
            ok += 1
        elif ex is None:
            ex = f"{mv:.6g} -> {cv:.6g}"
    print(f"{c:32s} {ok / len(rows):>15.1%}   {ex or ''}")

# ---------- 2. which physical flag does each CSV flag column follow ----------
print("\n" + "=" * 70 + "\n2) CSV FLAG COLUMNS vs PHYSICAL TCP FLAGS (TCP matched flows only)")
tcp = [(f, i) for f, i, d, m in rows if f.proto == 6]
print("TCP matched flows:", len(tcp))
letters = {"SYN": "S", "ACK": "A", "FIN": "F", "RST": "R", "PSH": "P", "URG": "U"}
phys = pd.DataFrame([{k: int(any(v in s for s in f.flagseq)) for k, v in letters.items()}
                     for f, i in tcp]) if tcp else pd.DataFrame()
for col in ["SYN Flag Count", "ACK Flag Count", "FIN Flag Count", "RST Flag Count",
            "PSH Flag Count", "URG Flag Count"]:
    if col not in df.columns or phys.empty:
        continue
    csvv = (df.iloc[[i for f, i in tcp]][col].to_numpy(dtype=float) > 0).astype(int)
    print(f"\nCSV '{col}' (>0)  distribution: {pd.Series(csvv).value_counts().to_dict()}")
    for k in letters:
        agree = float((phys[k].to_numpy() == csvv).mean())
        print(f"   agreement with physical {k:3s} present: {agree:.1%}")
if tcp:
    sample = pd.DataFrame({
        "src": [f"{f.source[0]}:{f.source[1]}" for f, i in tcp[:8]],
        "pkts": [len(f.all_len) for f, i in tcp[:8]],
        "phys_flags": [",".join(f.flagseq) for f, i in tcp[:8]],
        **{c: [df.iloc[i][c] for f, i in tcp[:8]] for c in ["SYN Flag Count", "ACK Flag Count",
                                                              "Init_Win_bytes_forward", "Total Fwd Packets"]
           if c in df.columns}})
    print("\nfirst 8 TCP matched flows:\n" + sample.to_string(index=False))
