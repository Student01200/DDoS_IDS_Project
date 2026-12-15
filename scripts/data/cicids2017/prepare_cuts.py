"""Cut the CIC-IDS2017 day PCAPs down to the parts this project uses (attack periods + one benign hour).
usage: python scripts/data/cicids2017/prepare_cuts.py PCAP_FOLDER [--out data/raw]
PCAP_FOLDER holds the UNB files (Monday-WorkingHours.pcap, Wednesday-workingHours.pcap, Friday-WorkingHours.pcap;
names are matched case-insensitively by day). Times are UTC (local time in the dataset = UTC-3). Writes cic17_*.pcap,
which data/manifests/datasets.json lists. Each attack is its own file so the 70/30 time split keeps every class in
both train and val. Friday's DDoS is the CIC-IDS2017 holdout."""
import argparse
import subprocess
import sys
from pathlib import Path

CUTS = {   # out name: (day, [(start UTC, end UTC), ...])
    "cic17_mon_benign.pcap":      ("monday",    [("2017-07-03T14:00", "2017-07-03T15:00")]),
    "cic17_wed_slowloris.pcap":   ("wednesday", [("2017-07-05T12:46", "2017-07-05T13:11")]),
    "cic17_wed_slowhttptest.pcap": ("wednesday", [("2017-07-05T13:13", "2017-07-05T13:36")]),
    "cic17_wed_hulk.pcap":        ("wednesday", [("2017-07-05T13:42", "2017-07-05T14:01")]),
    "cic17_wed_goldeneye.pcap":   ("wednesday", [("2017-07-05T14:09", "2017-07-05T14:24")]),
    "cic17_fri_ddos.pcap":        ("friday",    [("2017-07-07T18:55", "2017-07-07T19:17")]),
}

ap = argparse.ArgumentParser()
ap.add_argument("pcap_folder")
ap.add_argument("--out", default="data/raw")
a = ap.parse_args()
files = {p.name.lower(): p for p in Path(a.pcap_folder).glob("*.pcap")}
cutter = Path(__file__).with_name("cut_pcap_time.py")
for out, (day, ranges) in CUTS.items():
    src = next((p for n, p in files.items() if n.startswith(day)), None)
    if src is None:
        print(f"skip {out}: no {day} pcap in {a.pcap_folder}")
        continue
    dst = Path(a.out) / out
    if dst.is_file():
        print(f"exists {dst}")
        continue
    args = [sys.executable, str(cutter), str(src), str(dst)] + [t for r in ranges for t in r]
    subprocess.run(args, check=True)
