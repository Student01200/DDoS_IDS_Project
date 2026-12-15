"""Copy only the packets inside given UTC time ranges from a big pcap (pcap or pcapng; reads record headers only: disk speed, no Scapy; output is classic pcap).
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
last = max(e for _, e in ranges)
kept = total = 0


def inside(t):
    return any(a <= t < b for a, b in ranges)


def classic(f, out, gh):
    global kept, total
    end, div = MAGIC[gh[:4]]
    out.write(gh)
    hdr = struct.Struct(end + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, _ = hdr.unpack(h)
        data = f.read(incl)
        total += 1
        t = sec + frac / div
        if inside(t):
            out.write(h)
            out.write(data)
            kept += 1
        elif t > last + 60:
            return


def pcapng(f, out):
    """pcapng (the UNB files are pcapng) -> classic pcap with microsecond timestamps, only packets in the ranges."""
    global kept, total
    end, tsres, linktype, wrote_header = "<", [], None, False
    while True:
        bh = f.read(8)
        if len(bh) < 8:
            return
        btype = struct.unpack(end + "I", bh[:4])[0]
        if btype == 0x0A0D0D0A:                       # section header: byte order
            bom = f.read(4)
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(end + "I", bh[4:])[0]
            f.read(blen - 12)
            tsres = []
            continue
        blen = struct.unpack(end + "I", bh[4:])[0]
        body = f.read(blen - 8)
        if btype == 1:                                # interface description
            lt = struct.unpack(end + "H", body[:2])[0]
            res, opts = 1e6, body[8:-4]
            i = 0
            while i + 4 <= len(opts):
                code, ln = struct.unpack(end + "HH", opts[i:i + 4])
                if code == 0:
                    break
                if code == 9:
                    v = opts[i + 4]
                    res = 2.0 ** (v & 0x7F) if v & 0x80 else 10.0 ** v
                i += 4 + ln + (-ln % 4)
            tsres.append(res)
            if linktype is None:
                linktype = lt
                out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, lt))
                wrote_header = True
        elif btype == 6:                              # enhanced packet
            iface, hi, lo, cap, orig = struct.unpack(end + "IIIII", body[:20])
            total += 1
            t = ((hi << 32) | lo) / (tsres[iface] if iface < len(tsres) else 1e6)
            if inside(t) and wrote_header:
                sec = int(t)
                out.write(struct.pack("<IIII", sec, int(round((t - sec) * 1e6)) % 1000000, cap, orig))
                out.write(body[20:20 + cap])
                kept += 1
            elif t > last + 60:
                return


with open(src, "rb", buffering=64 << 20) as f, open(dst, "wb", buffering=32 << 20) as out:
    gh = f.read(24)
    if gh[:4] in MAGIC:
        classic(f, out, gh)
    elif gh[:4] == b"\x0a\x0d\x0d\x0a":
        f.seek(0)
        pcapng(f, out)
    else:
        sys.exit("unknown capture format")
print(f"read {total} packets, kept {kept} -> {dst}")
