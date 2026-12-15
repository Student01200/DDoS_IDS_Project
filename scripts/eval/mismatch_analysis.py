"""usage: python mismatch_analysis.py SLICE.pcap CSV [--rst-mode ignore|close] [--offset 10800]
Explains V5-vs-official-CSV mismatches: truncation of the slice vs flow-termination semantics."""
import sys, argparse
from argparse import Namespace
from collections import defaultdict
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path.cwd()))
import extract_flow_features_v5_modes as v5
ap = argparse.ArgumentParser()
ap.add_argument("pcap"); ap.add_argument("csv")
ap.add_argument("--rst-mode", default="ignore"); ap.add_argument("--fin-mode", default="none"); ap.add_argument("--offset", type=float, default=10800)
ap.add_argument("--tol", type=float, default=2.0)
a = ap.parse_args(); v5.ROUND_US = True
ns = Namespace(fin_mode=a.fin_mode, rst_mode=a.rst_mode, timeout_mode="idle", payload_mode="scapy", flag_mode="binary", timeout=120.0)
flows, total, _ = v5.extract(a.pcap, ns)
t0 = min(f.first for f in flows); t1 = max(f.last for f in flows)
df = pd.read_csv(a.csv, low_memory=False); df.columns = [c.strip() for c in df.columns]
df["_t"] = (pd.to_datetime(df["Timestamp"], errors="coerce") - pd.Timestamp("1970-01-01")).dt.total_seconds()
df = df.dropna(subset=["_t"]).reset_index(drop=True)
idx = defaultdict(list)
for i, r in enumerate(zip(df["Source IP"], df["Source Port"], df["Destination IP"], df["Destination Port"], df["Protocol"], df["_t"])):
    idx[(r[0], int(r[1]), r[2], int(r[3]), int(r[4]))].append((r[5], i))
rows = []
for f in flows:
    k = (f.source[0], f.source[1], f.destination[0], f.destination[1], f.proto)
    best = None
    for t, i in idx.get(k, []):
        d = abs(f.first - (t + a.offset))
        if d <= a.tol and (best is None or d < best[0]): best = (d, i)
    if best:
        c = df.iloc[best[1]]
        rows.append(dict(v5_pk=len(f.all_len), v5_fwd=len(f.fwd_len), v5_bwd=len(f.bwd_len), v5_dur=v5.to_us(f.last-f.first),
            csv_fwd=c["Total Fwd Packets"], csv_bwd=c["Total Backward Packets"], csv_dur=c["Flow Duration"],
            start_gap=best[0], to_end=t1-f.last, from_start=f.first-t0, flags=",".join(f.flagseq)[:30]))
m = pd.DataFrame(rows)
m["pk_ok"] = (m.v5_fwd == m.csv_fwd) & (m.v5_bwd == m.csv_bwd)
m["dur_ok"] = np.isclose(m.v5_dur, m.csv_dur, rtol=1e-3, atol=2)
print(f"matched {len(m)} | packets equal {m.pk_ok.mean():.1%} | duration equal {m.dur_ok.mean():.1%}")
bad = m[~m.pk_ok]
print("\nmismatching flows:", len(bad))
print("  CSV has MORE packets than V5:", int(((bad.csv_fwd+bad.csv_bwd) > (bad.v5_fwd+bad.v5_bwd)).sum()),
      "| FEWER:", int(((bad.csv_fwd+bad.csv_bwd) < (bad.v5_fwd+bad.v5_bwd)).sum()))
print("  flow last packet within 0.5s of slice end:", int((bad.to_end < 0.5).sum()), "of", len(bad),
      "| among ALL matched:", f"{(m.to_end<0.5).mean():.1%}")
print("  start_gap median ok/bad:", m[m.pk_ok].start_gap.median(), bad.start_gap.median())
print("\nV5 packet count distribution (bad vs ok):")
print(pd.concat([bad.v5_pk.value_counts().head(6).rename("bad"), m[m.pk_ok].v5_pk.value_counts().head(6).rename("ok")], axis=1).fillna(0).astype(int))
print("\nCSV packet totals in bad flows:", (bad.csv_fwd+bad.csv_bwd).describe()[["min","50%","max"]].to_dict())
print("\nsamples:"); print(bad.head(12).to_string())

m["csv_end_after_slice"] = (m.from_start + m.csv_dur/1e6) > (t1 - t0) + 0.001
print("\nTRUNCATION TEST: CSV flow end falls after slice end ->")
print("  among mismatching:", f"{bad.index.map(lambda i: m.csv_end_after_slice[i]).to_numpy().mean():.1%}",
      "| among matching:", f"{m[m.pk_ok].csv_end_after_slice.mean():.1%}")
cl = m[~m.csv_end_after_slice]
print("  flows whose CSV end is INSIDE the slice:", len(cl), "| packets equal:", f"{cl.pk_ok.mean():.2%}", "| duration equal:", f"{cl.dur_ok.mean():.2%}")
