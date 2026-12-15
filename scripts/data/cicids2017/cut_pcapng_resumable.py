"""Resumable pcapng time cut: binary-search the start offset, then copy until the end time; stops after a time budget
and saves its position in STATE so the next run continues. usage: cutng.py SRC DST STATE START_UTC END_UTC [budget_s]"""
import json, os, struct, sys, time
from datetime import datetime, timezone
src, dst, state_p, a, b = sys.argv[1:6]
budget = float(sys.argv[6]) if len(sys.argv) > 6 else 150
T0 = datetime.fromisoformat(a).replace(tzinfo=timezone.utc).timestamp()
T1 = datetime.fromisoformat(b).replace(tzinfo=timezone.utc).timestamp()
size = os.path.getsize(src)
f = open(src, "rb", buffering=64 << 20)
E = "<"
TSRES = 1e6


def read_header():
    f.seek(0)
    bh = f.read(12)
    blen = struct.unpack("<I", bh[4:8])[0]
    f.seek(blen)
    bh = f.read(8)
    btype, blen = struct.unpack("<II", bh)
    body = f.read(blen - 8)
    assert btype == 1
    return struct.unpack("<H", body[:2])[0]


def resync(off):
    """first EPB at or after off -> (offset, ts)"""
    f.seek(off)
    buf = f.read(1 << 20)
    i = 0
    while i + 28 < len(buf):
        if buf[i:i + 4] == b"\x06\x00\x00\x00":
            L = struct.unpack("<I", buf[i + 4:i + 8])[0]
            if 32 <= L <= 300000 and L % 4 == 0 and i + L + 8 <= len(buf):
                if struct.unpack("<I", buf[i + L - 4:i + L])[0] == L and buf[i + L:i + L + 4] in (b"\x06\x00\x00\x00", b"\x01\x00\x00\x00", b"\x05\x00\x00\x00", b"\x03\x00\x00\x00"):
                    hi, lo = struct.unpack("<II", buf[i + 12:i + 20])
                    return off + i, ((hi << 32) | lo) / TSRES
        i += 1
    return None, None


st = json.load(open(state_p)) if os.path.exists(state_p) else None
if st is None:
    lt = read_header()
    lo_off, hi_off = 0, size
    for _ in range(40):
        mid = (lo_off + hi_off) // 2
        o, t = resync(mid)
        if o is None or t >= T0:
            hi_off = mid
        else:
            lo_off = mid
        if hi_off - lo_off < (1 << 20):
            break
    o, t = resync(max(0, lo_off - (64 << 20)))      # back off 64 MB: packets are not perfectly time ordered
    with open(dst, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, lt))
    st = {"off": o, "kept": 0, "read": 0, "done": False, "start_found_ts": t}
if st["done"]:
    print("already done", st); sys.exit(0)
f.seek(st["off"])
t_start = time.time()
out = open(dst, "ab", buffering=32 << 20)
late = 0
while True:
    bh = f.read(8)
    if len(bh) < 8:
        st["done"] = True; break
    btype, blen = struct.unpack("<II", bh)
    body = f.read(blen - 8)
    if btype == 6:
        st["read"] += 1
        iface, hi, lo, cap, orig = struct.unpack("<IIIII", body[:20])
        t = ((hi << 32) | lo) / TSRES
        if T0 <= t < T1:
            sec = int(t)
            out.write(struct.pack("<IIII", sec, int(round((t - sec) * 1e6)) % 1000000, cap, orig))
            out.write(body[20:20 + cap])
            st["kept"] += 1
        elif t >= T1 + 60:
            late += 1
            if late > 1000:
                st["done"] = True; break
    if st["read"] % 20000 == 0 and time.time() - t_start > budget:
        break
st["off"] = f.tell()
out.close()
json.dump(st, open(state_p, "w"))
print(st, "progress %.1f%%" % (100 * st["off"] / size))
