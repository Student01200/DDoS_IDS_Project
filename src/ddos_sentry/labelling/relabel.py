"""Re-labels dataset rows by the REAL traffic type seen in the PCAP (from signature_timeline_*.csv made by relabel_timeline.py).
A row (flow start time) falls into a PCAP member; if that member is densely sampled (next member starts within MAX_GAP s) and one
signature holds >= MIN_SHARE of its attacker packets, the row gets that signature's class. Otherwise it is 'unknown'
(callers drop it, except rows the dataset itself calls UDPLag, which are zero-payload UDP trickles that this method cannot time-resolve).
Benign rows are never touched."""
import csv
import numpy as np

SIG2CLASS = {"NTP": "NTP", "DNS": "DNS", "LDAP": "LDAP", "MSSQL": "MSSQL", "NetBIOS": "NetBIOS", "SNMP": "SNMP",
             "SSDP": "SSDP", "TFTP": "TFTP", "TCP_SYN": "Syn", "ZERO_UDP": "UDPLag"}


def load_segments(timeline_csv, index_csv, min_share=0.6, min_pkts=50, max_gap=30.0):
    ep = {r["member"]: float(r["first_ts_epoch"]) for r in csv.DictReader(open(index_csv, encoding="utf-8"))}
    rows = [r for r in csv.DictReader(open(timeline_csv, encoding="utf-8")) if r["member"] in ep]
    rows.sort(key=lambda r: ep[r["member"]])
    starts = np.array([ep[r["member"]] for r in rows])
    raw = []
    for r in rows:
        ok = int(r["attacker_pkts"]) >= min_pkts and float(r["share1"]) >= min_share
        raw.append(SIG2CLASS.get(r["top1"]) if ok else None)
    labels = []
    for i, lab in enumerate(raw):
        end = starts[i + 1] if i + 1 < len(rows) else starts[i] + 3600
        if lab is not None and (end - starts[i]) > max_gap:
            # long span: only the first packets were sampled, so accept only if both neighbours show the same real type
            prev_l = raw[i - 1] if i > 0 else None
            next_l = raw[i + 1] if i + 1 < len(raw) else None
            lab = lab if (prev_l == lab and next_l == lab) else None
        labels.append(lab)
    return starts, labels


def apply(labels_series, epoch_utc, segs):
    """labels_series: dataset labels (pandas Series); epoch_utc: numpy array. Returns new labels (object array, None = drop)."""
    starts, seg_labels = segs
    idx = np.searchsorted(starts, epoch_utc, side="right") - 1
    out = np.empty(len(labels_series), dtype=object)
    lab = labels_series.to_numpy()
    for i in range(len(out)):
        if lab[i] == "BENIGN":
            out[i] = "BENIGN"
        elif idx[i] < 0:
            out[i] = None
        else:
            out[i] = seg_labels[idx[i]] or ("UDPLag" if lab[i] == "UDPLag" else None)
    return out
