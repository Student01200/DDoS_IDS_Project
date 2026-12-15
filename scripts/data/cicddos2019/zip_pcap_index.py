"""usage: python zip_pcap_index.py ZIP1 [ZIP2 ...]
Reads ONLY the first packet of every pcap inside the zip files (no extraction, no disk space).
Writes pcap_index.csv and prints a summary."""
import struct
import sys
import zipfile
from datetime import datetime, timezone

import pandas as pd

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def first_ts(fobj):
    head = fobj.read(24)
    if len(head) < 24:
        return None, "short"
    magic = head[:4]
    if magic in PCAP_MAGIC:
        endian, div = PCAP_MAGIC[magic]
        rec = fobj.read(16)
        if len(rec) < 16:
            return None, "no packets"
        sec, frac = struct.unpack(endian + "II", rec[:8])
        return sec + frac / div, "pcap"
    if magic == b"\x0a\x0d\x0d\x0a":
        return None, "pcapng"
    return None, "unknown"


def utc(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


rows = []
for zpath in sys.argv[1:]:
    print("reading", zpath, flush=True)
    with zipfile.ZipFile(zpath) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        for k, info in enumerate(infos):
            try:
                with z.open(info) as f:
                    ts, kind = first_ts(f)
            except Exception as e:  # noqa
                ts, kind = None, f"error: {e}"
            rows.append({"zip": zpath, "member": info.filename,
                         "size_mb": round(info.file_size / 1e6, 1),
                         "comp_mb": round(info.compress_size / 1e6, 1),
                         "first_ts_epoch": ts, "first_ts_utc": utc(ts), "kind": kind})
            if (k + 1) % 100 == 0:
                print(f"  {k + 1}/{len(infos)}", flush=True)

df = pd.DataFrame(rows)
if df.empty:
    sys.exit("no members found")
df = df.sort_values("first_ts_epoch", na_position="last").reset_index(drop=True)
df["next_first_ts_utc"] = df["first_ts_utc"].shift(-1)
df.to_csv("pcap_index.csv", index=False)

pd.set_option("display.width", 250)
pd.set_option("display.max_colwidth", 60)
print("\n=== SUMMARY ===")
print("members:", len(df), "| total uncompressed GB:", round(df["size_mb"].sum() / 1000, 1),
      "| total compressed GB:", round(df["comp_mb"].sum() / 1000, 1))
print("member sizes MB (min/median/max):", df["size_mb"].min(), df["size_mb"].median(), df["size_mb"].max())
print("kinds:", df["kind"].value_counts().to_dict())
print("per zip:\n", df.groupby("zip").agg(members=("member", "count"),
      first=("first_ts_utc", "min"), last=("first_ts_utc", "max")).to_string())
print("\nfirst 3 members:\n", df[["member", "size_mb", "first_ts_utc"]].head(3).to_string(index=False))
print("\nlast 3 members:\n", df[["member", "size_mb", "first_ts_utc"]].tail(3).to_string(index=False))
print("\nSaved: pcap_index.csv")