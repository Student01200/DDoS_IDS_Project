"""Capture normal traffic for the long benign run and for training data (phase 1/5).
usage (as Administrator / root): python scripts/lab/capture_benign.py --iface "Ethernet 2" --hours 24 --out data/raw/lab_benign
Writes one pcap per hour (lab_benign_000.pcap, ...) so a crash loses at most one hour. Only TCP/UDP over IPv4 is kept.
Capture only your own machine/lab, with the consent of everyone whose traffic passes this interface."""
import argparse
import time
from pathlib import Path

from scapy.all import AsyncSniffer, PcapWriter

ap = argparse.ArgumentParser()
ap.add_argument("--iface", required=True)
ap.add_argument("--hours", type=float, default=1.0)
ap.add_argument("--out", default="data/raw/lab_benign")
a = ap.parse_args()
Path(a.out).parent.mkdir(parents=True, exist_ok=True)
end = time.time() + a.hours * 3600
part = 0
while time.time() < end:
    path = f"{a.out}_{part:03d}.pcap"
    w = PcapWriter(path, append=False, sync=True)
    sn = AsyncSniffer(iface=a.iface, filter="ip and (tcp or udp)", prn=w.write, store=False)
    sn.start()
    time.sleep(min(3600, max(1, end - time.time())))
    sn.stop()
    w.close()
    print(time.strftime("%H:%M:%S"), "wrote", path, flush=True)
    part += 1
