"""usage (project folder):  python prepare_dec1_slices.py
Prepares test slices from the TRAINING day (2018-12-01) so we can check, with raw packets, the attacks that the
03-11 day does not contain: NTP, DNS, SNMP, SSDP, TFTP (+ LDAP, MSSQL, NetBIOS, UDP, UDPLag, Syn again).
Nothing is extracted: it indexes the first packet of every member of the four PCAP zips, finds the CSV<->PCAP clock
offset automatically (looks for the attacker 172.16.0.5), cuts one 60 s / <=150k-packet slice per attack into
dec_<name>.pcap and writes dec_<name>.csv = official CICFlowMeter rows of that span (one pass over the CSVs).
Writes pcap_index_dec1.csv. Edit the paths below if needed. Re-running skips existing slices."""
import csv
import io
import struct
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
from scapy.all import IP, PcapReader

PCAP_ZIPS = sys.argv[1].split(";") if len(sys.argv) > 1 else [
    r"D:\PCAP-01-12_0-0249.zip", r"D:\PCAP-01-12_0250-0499.zip",
    r"D:\PCAP-01-12_0500-0749(1).zip", r"D:\PCAP-01-12_0750-0818.zip"]
CSV_SRC = sys.argv[2] if len(sys.argv) > 2 else r"D:\CSV-01-12"      # folder with the csv files (or a .zip)
DAY = "2018-12-01"
ATTACKER = "172.16.0.5"
MAX_PACKETS = 150000
CUT_SECONDS = 60
# name: CSV local time to start the 60 s slice (inside the official attack windows)
SLICES = {
    "benign": "09:30:00", "NTP": "10:38:00", "DNS": "10:55:00", "LDAP": "11:25:00", "MSSQL": "11:38:00",
    "NetBIOS": "11:52:00", "SNMP": "12:15:00", "SSDP": "12:30:00", "UDP": "12:50:00", "UDPLag": "13:12:00",
    "Syn": "13:31:00", "TFTP": "14:00:00",
}
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
         b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}


def first_ts(f):
    h = f.read(24)
    if len(h) < 24 or h[:4] not in MAGIC:
        return None
    e, d = MAGIC[h[:4]]
    r = f.read(16)
    return None if len(r) < 16 else sum(struct.unpack(e + "II", r[:8])[i] / (1 if i == 0 else d) for i in (0, 1))


# ---------- 1) index
idx_file = Path("pcap_index_dec1.csv")
if idx_file.is_file():
    idx = pd.read_csv(idx_file)
else:
    rows = []
    for zp in PCAP_ZIPS:
        print("indexing", zp, flush=True)
        with zipfile.ZipFile(zp) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                try:
                    with z.open(info) as f:
                        t = first_ts(f)
                except Exception:
                    t = None
                rows.append({"zip": zp, "member": info.filename, "first_ts_epoch": t})
    idx = pd.DataFrame(rows)
    idx.to_csv(idx_file, index=False)
idx = idx[idx.first_ts_epoch.notna()].sort_values("first_ts_epoch").reset_index(drop=True)
print(f"index: {len(idx)} members, {pd.to_datetime(idx.first_ts_epoch.min(), unit='s')} .. "
      f"{pd.to_datetime(idx.first_ts_epoch.max(), unit='s')} UTC")


def epoch(hhmmss, offset_h):
    d = datetime.strptime(f"{DAY} {hhmmss}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (d + timedelta(hours=offset_h)).timestamp()


def member_for(ts):
    c = idx[idx.first_ts_epoch <= ts]
    return (c.iloc[-1]["zip"], c.iloc[-1]["member"]) if len(c) else (None, None)


def cut(zp, member, out, s, e, n):
    subprocess.run([sys.executable, "cut_from_zip.py", zp, member, out, "--start", str(s), "--end", str(e),
                    "--max-packets", str(n)], capture_output=True, text=True)


def attacker_packets(pcap):
    n = 0
    with PcapReader(pcap) as rd:
        for p in rd:
            if IP in p and p[IP].src == ATTACKER:
                n += 1
    return n


# ---------- 2) clock offset (CSV local -> PCAP UTC): probe with a known attack window
OFFSET = None
probe = SLICES["DNS"]
for off in (3.0, 2.0, 4.0, 0.0, 1.0, 5.0):
    s = epoch(probe, off)
    zp, m = member_for(s)
    if m is None:
        continue
    cut(zp, m, "_probe.pcap", s, s + 5, 20000)
    k = attacker_packets("_probe.pcap") if Path("_probe.pcap").is_file() else 0
    print(f"offset +{off} h: attacker packets in probe = {k}", flush=True)
    if k > 200:
        OFFSET = off
        break
Path("_probe.pcap").unlink(missing_ok=True)
if OFFSET is None:
    sys.exit("could not find the CSV/PCAP clock offset (no attacker packets found) - send me the output above")
print("clock offset: PCAP UTC = CSV time + %.0f h" % OFFSET)

# ---------- 3) cut slices
spans = {}
for name, start in SLICES.items():
    out = f"dec_{name}.pcap"
    s = epoch(start, OFFSET)
    if not (Path(out).is_file() and Path(out).stat().st_size > 24):
        zp, m = member_for(s)
        if m is None:
            print(f"!! {name}: not covered by the index"); continue
        print(f"[cut] {name}: {m}", flush=True)
        cut(zp, m, out, s, s + CUT_SECONDS, MAX_PACKETS)
    first = last = None
    if Path(out).is_file():
        with PcapReader(out) as rd:
            for p in rd:
                t = float(p.time); first = t if first is None else first; last = t
    if first is None:
        print(f"!! {name}: empty slice"); Path(out).unlink(missing_ok=True); continue
    spans[name] = (first, last)

# ---------- 4) CSV rows, one pass
wins = {}
for name, (f, l) in spans.items():
    fmt = "%Y-%m-%d %H:%M:%S"
    wins[name] = (datetime.fromtimestamp(f - OFFSET * 3600 - 1, tz=timezone.utc).strftime(fmt),
                  datetime.fromtimestamp(l - OFFSET * 3600 + 1, tz=timezone.utc).strftime(fmt))
    print(f"[csv-window] {name}: {wins[name][0]} .. {wins[name][1]}")


def csv_streams():
    p = Path(CSV_SRC)
    if p.is_dir():
        for fp in sorted(p.rglob("*.csv")):
            yield fp.name, open(fp, "r", encoding="utf-8-sig", errors="replace", newline="")
    else:
        z = zipfile.ZipFile(CSV_SRC)
        for n in z.namelist():
            if n.lower().endswith(".csv"):
                yield n, io.TextIOWrapper(z.open(n), encoding="utf-8-sig", errors="replace", newline="")


writers, files, counts, header = {}, {}, {n: 0 for n in wins}, None
for fname, fh in csv_streams():
    print("[csv] scanning", fname, flush=True)
    with fh:
        rd = csv.reader(fh)
        h = [x.strip() for x in next(rd)]
        ti = h.index("Timestamp")
        if header is None:
            header = h
            for name in wins:
                files[name] = open(f"dec_{name}.csv", "w", newline="", encoding="utf-8")
                writers[name] = csv.writer(files[name]); writers[name].writerow(header)
        for row in rd:
            if len(row) <= ti:
                continue
            t = row[ti].strip()
            for name, (lo, hi) in wins.items():
                if lo <= t < hi:
                    writers[name].writerow(row); counts[name] += 1
for f in files.values():
    f.close()
print("\n=== DONE ===")
for name in wins:
    print(f"{name:9s} dec_{name}.pcap + dec_{name}.csv ({counts[name]} official rows)")
