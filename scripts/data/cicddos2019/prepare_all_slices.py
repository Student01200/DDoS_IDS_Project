"""usage (from the project folder):  python prepare_all_slices.py [PCAP_ZIP] [CSV_ZIP]
One-time data preparation for the 03-11 (2018-11-03) day, WITHOUT extracting the zips:
 1) cuts PCAP slices (60 s, <=150k packets) for every attack window + a second slice later in each window
    (existing slice_*.pcap files are kept as they are),
 2) makes ONE pass over CSV-03-11.zip and writes csv_<slice>.csv = the official CICFlowMeter rows whose
    Timestamp falls in each slice's time span (CSV local time = PCAP UTC - 3 h).
Edit ZIP_PCAP / ZIP_CSV below if your paths differ. Safe to re-run (skips what exists)."""
import csv
import io
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
from scapy.all import PcapReader

if len(sys.argv) < 3:
    sys.exit("usage: python prepare_all_slices.py PCAP-03-11.zip CSV-03-11.zip")
ZIP_PCAP, ZIP_CSV = sys.argv[1], sys.argv[2]
DAY = "2018-11-03"
OFFSET_H = 3.0
MAX_PACKETS = 150000
CUT_SECONDS = 60
# name: (CSV window start, end)  - same windows as pick_members.py
WINDOWS = {
    "benign_quiet": ("09:25:00", "09:40:00", 300),
    "Portmap": ("09:44:00", "09:50:00", 60),
    "NetBIOS": ("10:02:00", "10:09:00", 60),
    "LDAP": ("10:22:00", "10:29:30", 60),
    "MSSQL": ("10:34:30", "10:42:00", 60),
    "UDP": ("10:53:30", "11:03:00", 60),
    "UDPLag": ("11:14:30", "11:24:00", 60),
    "Syn": ("11:29:30", "11:34:00", 120),
}
SECOND_SLICE_AFTER = 150  # seconds after the window start


def epoch(hhmmss, extra=0.0):
    d = datetime.strptime(f"{DAY} {hhmmss}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (d + timedelta(hours=OFFSET_H)).timestamp() + extra


idx = pd.read_csv("pcap_index.csv")
idx = idx[idx["first_ts_epoch"].notna()].sort_values("first_ts_epoch").reset_index(drop=True)


def member_for(ts):
    c = idx[idx["first_ts_epoch"] <= ts]
    return c.iloc[-1]["member"] if len(c) else None


jobs = {}  # slice name -> (start, end)
for name, (a, b, dur) in WINDOWS.items():
    s = epoch(a)
    jobs[f"slice_{name}"] = (s, s + dur)
    if name != "benign_quiet" and epoch(b) - s > SECOND_SLICE_AFTER + CUT_SECONDS + 5:
        jobs[f"slice_{name}_b"] = (s + SECOND_SLICE_AFTER, s + SECOND_SLICE_AFTER + CUT_SECONDS)

spans = {}
for name, (s, e) in jobs.items():
    out = Path(f"{name}.pcap")
    if not out.is_file() or out.stat().st_size == 0:
        m = member_for(s)
        if m is None:
            print(f"  !! {name}: window not covered by pcap_index.csv, skipping")
            continue
        print(f"[cut] {name}: member {m}", flush=True)
        r = subprocess.run([sys.executable, "cut_from_zip.py", ZIP_PCAP, m, str(out), "--start", str(s),
                            "--end", str(e), "--max-packets", str(MAX_PACKETS)], capture_output=True, text=True)
        print(r.stdout.strip() or r.stderr.strip()[-300:], flush=True)
    if not out.is_file() or out.stat().st_size == 0:
        print(f"  !! {name}: no slice produced, skipping")
        continue
    first = last = None
    with PcapReader(str(out)) as rd:
        for p in rd:
            t = float(p.time)
            first = t if first is None else first
            last = t
    if first is None:
        print(f"  !! {name}: slice is empty, skipping")
        out.unlink()
        continue
    spans[name] = (first, last)

# --- one pass over the CSV zip
wins = {}
for name, (f, l) in spans.items():
    lo = datetime.fromtimestamp(f - OFFSET_H * 3600 - 1, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    hi = datetime.fromtimestamp(l - OFFSET_H * 3600 + 1, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    wins[name] = (lo, hi)
    print(f"[csv-window] {name}: {lo} .. {hi}")
writers, files, counts = {}, {}, {n: 0 for n in wins}
header = None
with zipfile.ZipFile(ZIP_CSV) as z:
    for member in [n for n in z.namelist() if n.lower().endswith(".csv")]:
        print(f"[csv] scanning {member}", flush=True)
        with z.open(member) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="") as fh:
            rd = csv.reader(fh)
            h = [x.strip() for x in next(rd)]
            ti = h.index("Timestamp")
            if header is None:
                header = h
                for name in wins:
                    files[name] = open(f"csv_{name[6:]}.csv", "w", newline="", encoding="utf-8")
                    writers[name] = csv.writer(files[name])
                    writers[name].writerow(header)
            for row in rd:
                if len(row) <= ti:
                    continue
                t = row[ti].strip()
                for name, (lo, hi) in wins.items():
                    if lo <= t < hi:
                        writers[name].writerow(row)
                        counts[name] += 1
for f in files.values():
    f.close()
print("\n=== DONE ===")
for name in wins:
    print(f"{name:22s} pcap slice + csv_{name[6:]}.csv ({counts[name]} official rows)")
