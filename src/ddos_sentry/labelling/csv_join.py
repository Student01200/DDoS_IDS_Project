"""Label OUR flows by joining them to a corrected CICFlowMeter CSV (corrected CIC-IDS2017, Engelen et al., WTMC 2021)
on the 5-tuple and time. Our flow gets the label of the CSV flow(s) with the same endpoints, ports and protocol whose
time span [Timestamp, Timestamp + Flow Duration] overlaps ours (CSV timestamps are UTC).

Rules (never guess):
  - "<attack> - Attempted" rows are BENIGN (the attack tool ran but the payload did not reach/affect the victim;
    the dataset authors warn against treating them as a class)
  - attacks outside this project's scope (port scan, botnet, web attacks, brute force, infiltration, Heartbleed) are
    DROPPED, not relabelled as benign
  - no overlapping CSV flow, or overlapping CSV flows with different labels -> DROPPED and counted"""
import bisect
from collections import Counter, defaultdict

import pandas as pd

LABELS = {"BENIGN": "BENIGN", "DoS Hulk": "HTTPFlood", "DoS GoldenEye": "HTTPFlood", "DDoS": "HTTPFlood",
          "DoS Slowloris": "SlowHTTP", "DoS Slowhttptest": "SlowHTTP"}
COLUMNS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Label"]


def map_label(raw):
    raw = str(raw).strip()
    if raw.endswith("- Attempted"):
        return "BENIGN"
    return LABELS.get(raw)            # None = out of scope -> drop


def _key(a_ip, a_port, b_ip, b_port, proto):
    return (int(proto), *sorted(((str(a_ip), int(a_port)), (str(b_ip), int(b_port)))))


class CsvIndex:
    def __init__(self, df, slack_s=1.0):
        """df: corrected CSV with COLUMNS (other columns ignored)."""
        ts = pd.to_datetime(df["Timestamp"], utc=True)
        start = (ts - pd.Timestamp(0, tz="UTC")).dt.total_seconds().to_numpy()   # independent of datetime unit
        end = start + df["Flow Duration"].to_numpy(dtype=float) / 1e6
        self.slack = slack_s
        idx = defaultdict(list)
        for k, s, e, lab in zip(map(_key, df["Src IP"], df["Src Port"], df["Dst IP"], df["Dst Port"], df["Protocol"]),
                                start, end, df["Label"]):
            idx[k].append((s, e, lab))
        self.idx = {}
        for k, v in idx.items():
            v.sort()
            self.idx[k] = ([x[0] for x in v], v)
        self.rows = len(df)

    def label(self, flow):
        """Returns (label or None, reason)."""
        k = _key(flow.source[0], flow.source[1], flow.destination[0], flow.destination[1], flow.proto)
        hit = self.idx.get(k)
        if hit is None:
            return None, "no CSV flow with this 5-tuple"
        starts, rows = hit
        lo = bisect.bisect_left(starts, flow.first - 3600)     # CSV flows are at most an hour long
        hi = bisect.bisect_right(starts, flow.last + self.slack)
        labs = {map_label(lab) for s, e, lab in rows[lo:hi] if s <= flow.last + self.slack and e >= flow.first - self.slack}
        if not labs:
            return None, "no CSV flow overlapping in time"
        if None in labs:
            return None, "out-of-scope attack (port scan, botnet, web, ...)"
        if len(labs) > 1:
            return None, "CSV flows with different labels overlap"
        return labs.pop(), "ok"


def load_csv(path_or_buffer):
    return pd.read_csv(path_or_buffer, usecols=COLUMNS, low_memory=False)


def label_flows(flows, index):
    labels, why = [], Counter()
    for f in flows:
        lab, reason = index.label(f)
        labels.append(lab)
        if lab is None:
            why[reason] += 1
    return labels, dict(why)


__all__ = ["CsvIndex", "load_csv", "label_flows", "map_label"]


def index_for(cap, raw_dir):
    """CsvIndex for a manifest entry with method csv_join ("labels": "file.zip:member.csv" or "file.csv"), else None."""
    if cap.get("method") != "csv_join":
        return None
    from pathlib import Path
    src, _, member = cap["labels"].partition(":")
    src = Path(raw_dir) / src
    if member:
        import zipfile
        with zipfile.ZipFile(src) as z, z.open(member) as fh:
            return CsvIndex(load_csv(fh))
    return CsvIndex(load_csv(src))
