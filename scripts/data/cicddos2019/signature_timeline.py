"""usage: python scripts/data/cicddos2019/signature_timeline.py [--index pcap_index_dec1.csv] [--attacker 172.16.0.5] [--victim 192.168.50.1]
                                    [--packets 3000] [--step 1] [--out signature_timeline_dec1.csv] [--offset-h 4]
For EVERY member of the PCAP zips listed in the index, reads only the first N attacker->victim packets and records which
payload signatures they carry (NTP/SNMP/SSDP/DNS/LDAP/MSSQL/NetBIOS/TFTP/ZERO_UDP/TCP_SYN...). Shows how the real traffic type
changes over the day, to compare against the dataset's time-based labels. Reads little data per member (fast); single core."""
import argparse, csv, zipfile
from collections import Counter
from datetime import datetime, timedelta
from scapy.all import PcapReader, IP
from ddos_sentry.labelling.payload_signatures import classify

ap = argparse.ArgumentParser()
ap.add_argument("--index", default="data/manifests/pcap_index_dec1.csv")
ap.add_argument("--attacker", default="172.16.0.5"); ap.add_argument("--victim", default="192.168.50.1")
ap.add_argument("--packets", type=int, default=3000, help="attacker packets examined per member")
ap.add_argument("--max-read", type=int, default=400000, help="give up after reading this many packets in a member")
ap.add_argument("--step", type=int, default=1); ap.add_argument("--out", default="signature_timeline_dec1.csv")
ap.add_argument("--offset-h", type=float, default=4.0, help="PCAP UTC - CSV local time (hours)")
a = ap.parse_args()
rows = [r for r in csv.DictReader(open(a.index, encoding="utf-8")) if r.get("kind", "pcap") == "pcap"][::a.step]
res, zips = [], {}
for n, r in enumerate(rows, 1):
    z = zips.get(r["zip"]) or zips.setdefault(r["zip"], zipfile.ZipFile(r["zip"]))
    c, seen, read = Counter(), 0, 0
    try:
        with z.open(r["member"]) as f, PcapReader(f) as rd:
            for p in rd:
                read += 1
                if IP in p and p[IP].src == a.attacker and p[IP].dst == a.victim:
                    s = classify(p)
                    if s:
                        c[s] += 1; seen += 1
                if seen >= a.packets or read >= a.max_read:
                    break
    except Exception as e:
        print("  skip", r["member"], e); continue
    t = datetime.utcfromtimestamp(float(r["first_ts_epoch"])) - timedelta(hours=a.offset_h)
    tot = sum(c.values())
    top = c.most_common(3)
    res.append(dict(member=r["member"], first_ts_epoch=r["first_ts_epoch"], csv_local_time=t.strftime("%H:%M:%S"), attacker_pkts=tot,
                    top1=top[0][0] if top else "", share1=round(top[0][1] / tot, 3) if top else 0,
                    top2=top[1][0] if len(top) > 1 else "", share2=round(top[1][1] / tot, 3) if len(top) > 1 else 0,
                    top3=top[2][0] if len(top) > 2 else ""))
    print(f"[{n}/{len(rows)}] {r['member']:22s} {res[-1]['csv_local_time']}  {res[-1]['top1']} {res[-1]['share1']:.0%}  {res[-1]['top2']}", flush=True)
with open(a.out, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(res[0])); w.writeheader(); w.writerows(res)
print("\nsaved", a.out)
# run-length summary of the dominant signature
print("\n=== timeline (dominant signature, consecutive members merged) ===")
cur = None
for r in res:
    key = r["top1"] if r["attacker_pkts"] >= 50 else "(few packets)"
    if cur and cur[0] == key:
        cur[2] = r["csv_local_time"]; cur[3] += 1
    else:
        if cur: print(f"{cur[1]}-{cur[2]}  {cur[0]}  ({cur[3]} members)")
        cur = [key, r["csv_local_time"], r["csv_local_time"], 1]
if cur: print(f"{cur[1]}-{cur[2]}  {cur[0]}  ({cur[3]} members)")
