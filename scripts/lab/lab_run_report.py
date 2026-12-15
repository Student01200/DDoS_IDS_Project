"""Record one lab run (phase 5): attack start -> first incident on the backend, its family, and the sensor's drops.
usage: python scripts/lab/lab_run_report.py --db-dsn "mysql:host=127.0.0.1;dbname=ddos_sentry" --start 2026-12-20T10:00:00Z
           --attack syn-spoofed --expected "TCP SYN flood" [--victim 192.168.56.10]
Reads the incidents and sensor_status tables through PHP (same DB the dashboard uses) and appends a row to
reports/lab_runs.csv. Start time = the 'start' line that scripts/lab/attacks.sh wrote to lab_runs.log."""
import argparse
import csv
import json
import subprocess
from datetime import datetime
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--db-dsn", required=True)
ap.add_argument("--db-user", default="root")
ap.add_argument("--start", required=True, help="UTC, e.g. 2026-12-20T10:00:00Z")
ap.add_argument("--attack", required=True)
ap.add_argument("--expected", required=True, help="expected family, e.g. 'TCP SYN flood'")
ap.add_argument("--victim")
ap.add_argument("--php", default="php")
a = ap.parse_args()
t0 = int(datetime.fromisoformat(a.start.replace("Z", "+00:00")).timestamp())
php = ("$p=new PDO($argv[1],$argv[2],'');$q=$p->prepare('SELECT * FROM incidents WHERE end_ts>=? ORDER BY start_ts');"
       "$q->execute([(int)$argv[3]]);$s=$p->query('SELECT * FROM sensor_status ORDER BY last_seen DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);"
       "echo json_encode(['inc'=>$q->fetchAll(PDO::FETCH_ASSOC),'sensor'=>$s]);")
r = json.loads(subprocess.run([a.php, "-r", php, a.db_dsn, a.db_user, str(t0)], capture_output=True, text=True, check=True).stdout)
incs = [i for i in r["inc"] if not a.victim or i["dst_ip"] == a.victim]
first = incs[0] if incs else None
row = {"attack": a.attack, "start_utc": a.start, "expected_family": a.expected,
       "incidents": len(incs), "first_family": first["family"] if first else "",
       "family_correct": bool(first and first["family"] == a.expected),
       "latency_s": (int(first["start_ts"]) - t0) if first else "",
       "detectors": first["detectors"] if first else "",
       "sensor_dropped": (r["sensor"] or {}).get("dropped", ""), "sensor_evictions": (r["sensor"] or {}).get("evictions", "")}
out = Path("reports/lab_runs.csv")
out.parent.mkdir(exist_ok=True)
new = not out.is_file()
with open(out, "a", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(row))
    if new:
        w.writeheader()
    w.writerow(row)
print(row)
