"""Build the training set from PCAPs with OUR extractor (the code the sensor runs), labelled from the PCAP side.

usage: python scripts/data/build_training_set.py --raw-dir data/raw --profile live_v4 [--jobs 2]

Reads data/manifests/datasets.json. For every capture: extract flows with the profile, label them
(ddos_sentry.labelling.pcap_labels), write one row per flow. Splits are fixed, never random rows:
  holdout captures (day 2018-11-03)  -> data/processed/<profile>/holdout_flows.csv.gz   (never used for training)
  train captures                      -> first 70 % of each capture's time = 'train', last 30 % = 'val'
     (each CICDDoS2019 attack has one capture, so a capture-level split would remove whole classes; a time block
      keeps near-copies from the same minute on one side of the split)
Writes data/processed/<profile>/flows.csv.gz (train+val), the class table reports/class_table_<profile>.csv and
reports/build_<profile>.json (per-capture stats, dropped flows, sha256 of every input)."""
import argparse
import hashlib
import json
import sys
import time
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd

from ddos_sentry.features import extractor as v5
from ddos_sentry.features import profiles
from ddos_sentry.labelling.pcap_labels import extract_labelled

VAL_SHARE = 0.3


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def one(job):
    cap, raw_dir, prof_name = job
    _, prof = profiles.get(prof_name)
    path = Path(raw_dir) / cap["file"]
    t0 = time.time()
    index = None
    if cap["method"] == "csv_join":          # "labels": "CICIDS2017_improved.zip:wednesday.csv" (or a plain .csv path)
        from ddos_sentry.labelling.csv_join import CsvIndex, load_csv
        src, _, member = cap["labels"].partition(":")
        src = Path(raw_dir) / src
        if member:
            import zipfile
            with zipfile.ZipFile(src) as z, z.open(member) as fh:
                index = CsvIndex(load_csv(fh))
        else:
            index = CsvIndex(load_csv(src))
    flows, labels, st = extract_labelled(path, prof, cap["method"], cap.get("attackers", ()), cap.get("label"), index)
    feats = pd.DataFrame([v5.features_for(f, prof) for f in flows], columns=v5.FEATURES)
    meta = pd.DataFrame({
        "capture": cap["file"], "day": cap["day"], "source": cap["source"],
        "src_ip": [f.source[0] for f in flows], "dst_ip": [f.destination[0] for f in flows],
        "start": [f.first for f in flows], "end": [f.last for f in flows],
        "packets": [len(f.all_len) for f in flows], "end_reason": [f.end_reason for f in flows], "Label": labels})
    d = pd.concat([meta, feats], axis=1)
    d = d[d.Label.notna()].reset_index(drop=True)
    if cap["split"] == "holdout":
        d["split"] = "holdout"
    else:
        t_lo, t_hi = d.start.min(), d.start.max()
        cut = t_lo + (1 - VAL_SHARE) * (t_hi - t_lo)
        d["split"] = np.where(d.start < cut, "train", "val")
    st.update(file=cap["file"], sha256=sha256(path), seconds=round(time.time() - t0, 1),
              kept=int(len(d)), labels=d.Label.value_counts().to_dict())
    return d, st


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/manifests/datasets.json")
    ap.add_argument("--raw-dir", default="data/raw")
    ap.add_argument("--profile", default="live_v4")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    profiles.get(a.profile)
    caps = json.loads(Path(a.manifest).read_text(encoding="utf-8"))["captures"]
    missing = [c["file"] for c in caps if not (Path(a.raw_dir) / c["file"]).is_file()]
    if missing:
        print("WARNING: skipped, not found in", a.raw_dir, ":", ", ".join(missing), file=sys.stderr)
    caps = [c for c in caps if c["file"] not in missing]
    out = Path(a.out_dir or f"data/processed/{a.profile}")
    out.mkdir(parents=True, exist_ok=True)
    with Pool(a.jobs) as pool:
        res = pool.map(one, [(c, a.raw_dir, a.profile) for c in caps], chunksize=1)
    frames = [d for d, _ in res]
    stats = [s for _, s in res]
    allf = pd.concat(frames, ignore_index=True)
    tv, ho = allf[allf.split != "holdout"], allf[allf.split == "holdout"]
    tv.to_csv(out / "flows.csv.gz", index=False)
    if len(ho):
        ho.to_csv(out / "holdout_flows.csv.gz", index=False)
    Path("reports").mkdir(exist_ok=True)
    table = allf.pivot_table(index="Label", columns="split", values="packets", aggfunc="size", fill_value=0)
    table.to_csv(f"reports/class_table_{a.profile}.csv")
    Path(f"reports/build_{a.profile}.json").write_text(json.dumps(
        {"profile": profiles.get(a.profile), "manifest": a.manifest, "val_share": VAL_SHARE, "captures": stats},
        indent=2, default=str), encoding="utf-8")
    print(table.to_string())
    for s in stats:
        print(f"{s['file']:<26} flows {s['flows']:>7} kept {s['kept']:>7} dropped {sum(s['dropped'].values()):>6} {s['seconds']}s")


if __name__ == "__main__":
    main()
