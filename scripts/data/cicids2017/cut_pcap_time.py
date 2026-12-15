"""Copy only the packets inside given UTC time ranges from a big pcap (reads record headers only: disk speed, no Scapy).
usage: python scripts/data/cicids2017/cut_pcap_time.py Wednesday-WorkingHours.pcap OUT.pcap 2017-07-05T12:40 2017-07-05T14:30 [more ranges...]
CIC-IDS2017 local time is UTC-3 (e.g. DoS Hulk 10:43-11:00 local = 13:43-14:00 UTC)."""
import struct
import sys
from datetime import datetime, timezone

if len(sys.argv) < 5 or len(sys.argv) % 2 == 0:
    sys.exit(__doc__)
src, dst = sys.argv[1], sys.argv[2]
ranges = [(datetime.fromisoformat(sys.argv[i]).replace(tzinfo=timezone.utc).timestamp(),
           datetime.fromisoformat(sys.argv[i + 1]).replace(tzinfo=timezone.utc).timestamp())
          for i in range(3, len(sys.argv), 2)]
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
         b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
kept = total = 0
with open(src, "rb") as f, open(dst, "wb") as out:
    gh = f.read(24)
    if gh[:4] not in MAGIC:
        sys.exit("not a classic pcap file (pcapng is not supported: convert with editcap -F pcap)")
    end, div = MAGIC[gh[:4]]
    out.write(gh)
    hdr = struct.Struct(end + "IIII")
    last = max(e for _, e in ranges)
    while True:
        h = f.read(16)
        if len(h) < 16:
            break
        sec, frac, incl, _ = hdr.unpack(h)
        data = f.read(incl)
        total += 1
        t = sec + frac / div
        if any(a <= t < b for a, b in ranges):
            out.write(h)
            out.write(data)
            kept += 1
        elif t > last + 60:
            break
print(f"read {total} packets, kept {kept} -> {dst}")
