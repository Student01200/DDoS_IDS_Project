"""usage: python cut_from_zip.py ZIP MEMBER OUT.pcap [--start EPOCH] [--end EPOCH] [--max-packets N]
Streams ONE pcap member out of a zip (no extraction) and writes only the requested slice to OUT.pcap."""
import argparse
import zipfile

from scapy.all import PcapReader, PcapWriter

ap = argparse.ArgumentParser()
ap.add_argument("zip")
ap.add_argument("member")
ap.add_argument("out")
ap.add_argument("--start", type=float, default=0.0, help="epoch seconds (UTC)")
ap.add_argument("--end", type=float, default=float("inf"), help="epoch seconds (UTC)")
ap.add_argument("--max-packets", type=int, default=300000)
a = ap.parse_args()

read = written = 0
first = last = None
with zipfile.ZipFile(a.zip) as z, z.open(a.member) as f, PcapReader(f) as rd, \
        PcapWriter(a.out, sync=False) as wr:
    for p in rd:
        read += 1
        t = float(p.time)
        if t < a.start:
            continue
        if t > a.end:
            break
        wr.write(p)
        written += 1
        first = t if first is None else first
        last = t
        if written >= a.max_packets:
            break
print(f"read {read} packets, wrote {written} to {a.out}")
print("first/last epoch written:", first, last)