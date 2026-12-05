"""usage: python pick_members.py [offset_hours]   (default 3: CSV local time + 3h = UTC)
Reads pcap_index.csv and prints, for each attack window of the 03-11 (2018-11-03) day, which pcap
members cover it and a ready-to-run cut command."""
import sys
from datetime import datetime, timedelta, timezone

import pandas as pd

OFFSET_H = float(sys.argv[1]) if len(sys.argv) > 1 else 3.0
DAY = "2018-11-03"
# (start, end, seconds to cut)  - CSV local time, conservative inside the official windows
WINDOWS = {
    "benign_quiet": ("09:25:00", "09:40:00", 300),
    "Portmap(unseen)": ("09:44:00", "09:50:00", 60),
    "NetBIOS": ("10:02:00", "10:09:00", 60),
    "LDAP": ("10:22:00", "10:29:30", 60),
    "MSSQL": ("10:34:30", "10:42:00", 60),
    "UDP": ("10:53:30", "11:03:00", 60),
    "UDPLag": ("11:14:30", "11:24:00", 60),
    "Syn": ("11:29:30", "11:34:00", 120),
}

df = pd.read_csv("pcap_index.csv")
df = df[df["first_ts_epoch"].notna()].sort_values("first_ts_epoch").reset_index(drop=True)
df["end_ep"] = df["first_ts_epoch"].shift(-1).fillna(float("inf"))


def epoch(hhmmss):
    d = datetime.strptime(f"{DAY} {hhmmss}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (d + timedelta(hours=OFFSET_H)).timestamp()


print(f"offset used: UTC = CSV time + {OFFSET_H} h")
print(f"index covers {pd.to_datetime(df['first_ts_epoch'].min(), unit='s')} .. "
      f"{pd.to_datetime(df['first_ts_epoch'].max(), unit='s')} UTC | members: {len(df)}\n")
for name, (a, b, dur) in WINDOWS.items():
    s, e = epoch(a), epoch(b)
    hit = df[(df["first_ts_epoch"] <= e) & (df["end_ep"] >= s)]
    print("=" * 78)
    print(f"{name}: CSV {a}-{b}  ->  UTC epoch {s:.0f} .. {e:.0f}")
    if hit.empty:
        print("  no member covers this window")
        continue
    print("  members:", ", ".join(f"{m} ({mb:.0f} MB)" for m, mb in zip(hit["member"], hit["size_mb"])))
    first = hit.iloc[0]
    print(f'  python cut_from_zip.py "{first["zip"]}" "{first["member"]}" slice_{name.split("(")[0]}.pcap '
          f"--start {s:.0f} --end {s + dur:.0f} --max-packets 150000")