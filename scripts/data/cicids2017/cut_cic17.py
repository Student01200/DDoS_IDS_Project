r"""One pass over each CIC-IDS2017 day file (pcap or pcapng) -> the cut files this project uses.
usage:  python cut_cic17.py E:\cic  C:\xampp\htdocs\fullstack\Github_DDoS_IDS_Project\data\raw
Times are UTC (dataset local time = UTC-3). Prints progress; safe to re-run (existing outputs are skipped)."""
import os
import struct
import sys
import time
from datetime import datetime, timezone

CUTS = {
    "monday": {"cic17_mon_benign.pcap": ("2017-07-03T14:00", "2017-07-03T15:00")},
    "wednesday": {"cic17_wed_slowloris.pcap": ("2017-07-05T12:46", "2017-07-05T13:11"),
                  "cic17_wed_slowhttptest.pcap": ("2017-07-05T13:13", "2017-07-05T13:36"),
                  "cic17_wed_hulk.pcap": ("2017-07-05T13:42", "2017-07-05T14:01"),
                  "cic17_wed_goldeneye.pcap": ("2017-07-05T14:09", "2017-07-05T14:24")},
}


def ts(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp()


def cut_day(src, outdir, cuts):
    todo = {name: (ts(a), ts(b)) for name, (a, b) in cuts.items() if not os.path.exists(os.path.join(outdir, name))}
    if not todo:
        print("all outputs exist for", src)
        return
    tmp = {n: open(os.path.join(outdir, n + ".part"), "wb", buffering=32 << 20) for n in todo}
    kept = {n: 0 for n in todo}
    last = max(b for _, b in todo.values())
    size = os.path.getsize(src)
    t0 = time.time()
    n = 0
    with open(src, "rb", buffering=64 << 20) as f:
        head = f.read(24)
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            ng, end, res, hdr_written = True, "<", 1e6, False
            f.seek(0)
        else:
            ng = False
            end = "<" if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            div = 1e9 if head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
            for o in tmp.values():
                o.write(head)
        while True:
            if ng:
                bh = f.read(8)
                if len(bh) < 8:
                    break
                btype, blen = struct.unpack(end + "II", bh)
                if btype == 0x0A0D0D0A:
                    bom = f.read(4)
                    end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                    blen = struct.unpack(end + "I", bh[4:])[0]
                    f.read(blen - 12)
                    continue
                body = f.read(blen - 8)
                if btype == 1 and not hdr_written:
                    lt = struct.unpack(end + "H", body[:2])[0]
                    for o in tmp.values():
                        o.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, lt))
                    hdr_written = True
                    continue
                if btype != 6:
                    continue
                _, hi, lo, cap, orig = struct.unpack(end + "IIIII", body[:20])
                t = ((hi << 32) | lo) / res
                data = body[20:20 + cap]
            else:
                h = f.read(16)
                if len(h) < 16:
                    break
                sec, frac, cap, orig = struct.unpack(end + "IIII", h)
                data = f.read(cap)
                t = sec + frac / div
            n += 1
            for name, (a, b) in todo.items():
                if a <= t < b:
                    s = int(t)
                    tmp[name].write(struct.pack("<IIII", s, int(round((t - s) * 1e6)) % 1000000, cap, orig))
                    tmp[name].write(data)
                    kept[name] += 1
                    break
            if t > last + 120:
                break
            if n % 500000 == 0:
                print(f"  {os.path.basename(src)}: {100 * f.tell() / size:5.1f}%  {n} packets  {time.time() - t0:.0f}s  kept {kept}", flush=True)
    for name, o in tmp.items():
        o.close()
        os.replace(os.path.join(outdir, name + ".part"), os.path.join(outdir, name))
    print("done", src, kept, f"{time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    folder, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    files = {f.lower(): os.path.join(folder, f) for f in os.listdir(folder) if f.lower().endswith(".pcap")}
    for day, cuts in CUTS.items():
        src = next((p for name, p in files.items() if name.startswith(day)), None)
        if src is None:
            print("no", day, "file in", folder)
            continue
        cut_day(src, outdir, cuts)
