"""usage: python sample_training_timestrat.py [CSV_DIR_OR_GLOB=D:\\CSV-01-12] [--per-class 10000] [--bin-min 5] [--out training_sample_v2.csv]
Builds a TIME-STRATIFIED, class-balanced training sample from the official CSVs: every class gets equal rows from every
5-minute bin of its attack period, instead of one random draw (which in the old sample came from a narrow stretch).
Labels are kept exactly as the dataset gives them (no relabelling). Single streaming pass, low memory."""
import argparse, glob, os, sys
import numpy as np, pandas as pd

FEATURES = ["Flow Duration","Total Fwd Packets","Total Backward Packets","Total Length of Fwd Packets",
 "Total Length of Bwd Packets","Flow IAT Mean","Packet Length Mean","SYN Flag Count","ACK Flag Count","Protocol",
 "Fwd Packets/s","Bwd Packets/s","Fwd Packet Length Mean","Bwd Packet Length Mean","Fwd Packet Length Std",
 "Bwd Packet Length Std","Flow IAT Std","Flow IAT Max","Fwd IAT Mean","Bwd IAT Mean"]
META = ["Flow ID","Source IP","Source Port","Destination IP","Destination Port","Timestamp","Label"]
NAMES = {"DrDoS_DNS":"DNS","DrDoS_LDAP":"LDAP","DrDoS_MSSQL":"MSSQL","DrDoS_NTP":"NTP","DrDoS_NetBIOS":"NetBIOS",
         "DrDoS_SNMP":"SNMP","DrDoS_SSDP":"SSDP","DrDoS_UDP":"UDP","UDP-lag":"UDPLag"}
ap = argparse.ArgumentParser()
ap.add_argument("src", nargs="?", default=r"D:\CSV-01-12")
ap.add_argument("--per-class", type=int, default=10000)
ap.add_argument("--bin-min", type=int, default=1)
ap.add_argument("--keep-per-bin", type=int, default=3000)
ap.add_argument("--out", default="training_sample_v2.csv")
ap.add_argument("--seed", type=int, default=7)
ap.add_argument("--timeline", default=None, help="signature_timeline_dec1.csv: relabel attack rows by real PCAP content")
ap.add_argument("--index", default="pcap_index_dec1.csv")
ap.add_argument("--offset-h", type=float, default=4.0, help="PCAP UTC = CSV local time + this many hours")
a = ap.parse_args()
files = (sorted(glob.glob(os.path.join(a.src, "**", "*.csv"), recursive=True)) if os.path.isdir(a.src)
         else sorted(glob.glob(a.src, recursive=True)))
if not files: sys.exit(f"no CSV files found at {a.src}")
rng = np.random.default_rng(a.seed)
segs = None
if a.timeline:
    import relabel_by_signature as rbs
    segs = rbs.load_segments(a.timeline, a.index)
    print("relabelling attack rows by PCAP signatures:", sum(1 for x in segs[1] if x), "usable members of", len(segs[1]))
dropped = {}
best = {}   # (label, bin) -> DataFrame (<= keep-per-bin lowest random keys)
for f in files:
    print("[scan]", os.path.basename(f), flush=True)
    need = set(FEATURES + META)
    for ch in pd.read_csv(f, chunksize=200_000, low_memory=False, usecols=lambda c: c.strip() in need):
        ch.columns = [c.strip() for c in ch.columns]
        ch = ch.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURES + ["Label", "Timestamp"])
        ch["Label"] = ch["Label"].replace(NAMES)
        t = pd.to_datetime(ch["Timestamp"], errors="coerce")
        ch = ch[t.notna()].copy(); t = t[t.notna()]
        if segs is not None:
            ch["CIC_Label"] = ch["Label"]
            ep = ((t - pd.Timestamp("1970-01-01")).dt.total_seconds() + a.offset_h * 3600).to_numpy()
            new = rbs.apply(ch["Label"], ep, segs)
            for o in ch["Label"][pd.isna(pd.Series(new, index=ch.index))].tolist():
                dropped[o] = dropped.get(o, 0) + 1
            keep = pd.notna(pd.Series(new, index=ch.index)).to_numpy()
            ch["Label"] = new
            ch, t = ch[keep].copy(), t[keep]
        ch["_bin"] = t.dt.floor(f"{a.bin_min}min").astype(str).to_numpy()
        ch["_key"] = rng.random(len(ch))
        for (lab, b), g in ch.groupby(["Label", "_bin"]):
            old = best.get((lab, b))
            g = g if old is None else pd.concat([old, g])
            best[(lab, b)] = g.nsmallest(a.keep_per_bin, "_key")
out = []
for lab in sorted({k[0] for k in best}):
    bins = [k for k in best if k[0] == lab]
    quota = max(1, a.per_class // len(bins))
    parts = [best[k].nsmallest(quota, "_key") for k in bins]
    d = pd.concat(parts)
    if len(d) > a.per_class:
        d = d.nsmallest(a.per_class, "_key")
    print(f"{lab:10s} bins={len(bins):3d} quota/bin={quota:5d} rows={len(d)}")
    out.append(d)
if dropped: print("dropped (no clear real type):", dropped)
res = pd.concat(out).drop(columns=["_bin", "_key"])
cols = [c for c in META + ["CIC_Label"] if c in res.columns] + FEATURES
res[cols].to_csv(a.out, index=False)
print("saved", a.out, res.shape)
