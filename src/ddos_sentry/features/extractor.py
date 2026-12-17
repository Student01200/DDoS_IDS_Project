"""
ddos_sentry.features.extractor - packets -> flows -> the 20 features. The same code builds training data and live flows.
Command line:  python -m ddos_sentry.features.extractor --pcap FILE --output features.csv

History: this was extract_flow_features_v5_modes.py.

Differences from V4 (all optional, defaults keep V4 behaviour unless noted):
  --fin-mode   none|first     (default none  = V4)  close flow at the first FIN
  --rst-mode   close|ignore   (default close = V4)  close flow at RST
  --timeout-mode idle|start   (default idle  = V4)  idle gap vs time since flow start
  --payload-mode scapy|iplen  (default scapy = V4)  payload from Scapy or from IP header
  --flag-mode  binary|count|csv (default binary)  SYN/ACK as 0/1 physical, per-packet count, or CIC-CSV convention (SYN=0, ACK=SYN present)
New: FlowTable class (same object can be fed by a live sniffer later),
     'Row' and 'Scorable' (>=2 packets) columns in diagnostics, nothing is deleted.
"""
import argparse
import math
import statistics
from collections import Counter, OrderedDict, namedtuple
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from scapy.all import PcapReader, IP, TCP, UDP

from ddos_sentry.schema import FEATURES  # noqa: E402  (the one feature list)
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
ROUND_US = False   # --round-us: durations/IATs as integer microseconds (pcap resolution), like CICFlowMeter
Pkt = namedtuple("Pkt", "number proto src dst length ts flags flagstr")


def mean(v):
    return statistics.mean(v) if v else 0.0


def std(v):
    return statistics.stdev(v) if len(v) > 1 else 0.0


def to_us(seconds):
    v = max(0.0, seconds * 1_000_000)
    return float(round(v)) if ROUND_US else v


def gaps_us(times):
    return [to_us(times[i] - times[i - 1]) for i in range(1, len(times))]


def parse_packet(packet, number, payload_mode="scapy"):
    if IP not in packet:
        return None
    if TCP in packet:
        proto, layer = 6, packet[TCP]
    elif UDP in packet:
        proto, layer = 17, packet[UDP]
    else:
        return None
    ip = packet[IP]
    ts = float(packet.time)
    if not math.isfinite(ts):
        return None
    length = len(bytes(layer.payload))
    if payload_mode == "iplen" and ip.len:
        hdr = layer.dataofs * 4 if proto == 6 else 8
        calc = ip.len - ip.ihl * 4 - hdr
        if calc >= 0:
            length = calc
    flags = int(layer.flags) if proto == 6 else 0
    return Pkt(number, proto, (ip.src, int(layer.sport)), (ip.dst, int(layer.dport)),
               length, ts, flags, str(layer.flags) if proto == 6 else "")


class Flow:
    def __init__(self, flow_id, p):
        self.flow_id, self.proto = flow_id, p.proto
        self.source, self.destination = p.src, p.dst
        self.first = self.last = p.ts
        self.fwd_len, self.bwd_len, self.all_len = [], [], []
        self.fwd_t, self.bwd_t, self.all_t = [], [], []
        self.syn = self.ack = 0
        self.flagseq, self.numbers = [], []
        self.end_reason = ""

    def add(self, p):
        self.all_len.append(p.length)
        self.all_t.append(p.ts)
        self.numbers.append(p.number)
        if p.src == self.source:
            self.fwd_len.append(p.length)
            self.fwd_t.append(p.ts)
        else:
            self.bwd_len.append(p.length)
            self.bwd_t.append(p.ts)
        if self.proto == 6:
            self.syn += bool(p.flags & SYN)
            self.ack += bool(p.flags & ACK)
            self.flagseq.append(p.flagstr)
        self.last = p.ts


class FlowTable:
    """Groups packets into bidirectional flows. Timeouts:
      idle   - a flow is closed when no packet arrived for `timeout` seconds (timeout_mode="idle"; "start" = since first)
      active - a flow older than `active_timeout` seconds is closed and the rest continues as a NEW flow, so a flood
               that never pauses on one 5-tuple is still scored every few seconds (None = off, as in CICFlowMeter CSVs)
    Memory is bounded: at most `max_flows` open flows; the least recently updated one is closed ("EVICTED", still
    scored) when a new flow needs room, and `evictions` counts how often that happened."""

    def __init__(self, fin_mode="none", rst_mode="close", timeout_mode="idle",
                 timeout=120.0, active_timeout=None, max_flows=200_000):
        self.fin_mode, self.rst_mode = fin_mode, rst_mode
        self.timeout_mode, self.timeout = timeout_mode, timeout
        self.active_timeout, self.max_flows = active_timeout, max_flows
        self.active, self.done, self.counter = OrderedDict(), [], 0
        self.evictions = 0

    @classmethod
    def from_profile(cls, prof, max_flows=200_000):
        return cls(prof["fin_mode"], prof["rst_mode"], "idle", prof["idle_timeout"], prof.get("active_timeout"), max_flows)

    def _close(self, key, reason):
        flow = self.active.pop(key)
        flow.end_reason = reason
        self.done.append(flow)

    def add_packet(self, p):
        key = (p.proto, *sorted((p.src, p.dst)))
        flow = self.active.get(key)
        if flow is not None:
            if self.timeout_mode == "idle":
                expired = (p.ts - flow.last) > self.timeout or p.ts < flow.last
            else:
                expired = (p.ts - flow.first) > self.timeout or p.ts < flow.last
            if expired:
                self._close(key, "TIMEOUT")
                flow = None
            elif self.active_timeout is not None and (p.ts - flow.first) > self.active_timeout:
                self._close(key, "ACTIVE_TIMEOUT")
                flow = None
        if flow is None:
            if len(self.active) >= self.max_flows:
                oldest = next(iter(self.active))
                self._close(oldest, "EVICTED")
                self.evictions += 1
            self.counter += 1
            flow = Flow(self.counter, p)
            self.active[key] = flow
        else:
            self.active.move_to_end(key)
        flow.add(p)
        if p.proto == 6:
            if self.fin_mode == "first" and p.flags & FIN:
                self._close(key, "FIN")
            elif self.rst_mode == "close" and p.flags & RST:
                self._close(key, "RST")

    def expire(self, now):
        """For live capture: close flows idle longer than the timeout, and flows older than the active timeout."""
        for key in [k for k, f in self.active.items() if now - f.last > self.timeout]:
            self._close(key, "TIMEOUT")
        if self.active_timeout is not None:
            for key in [k for k, f in self.active.items() if now - f.first > self.active_timeout]:
                self._close(key, "ACTIVE_TIMEOUT")

    def finish(self):
        for key in list(self.active):
            self._close(key, "END_OF_CAPTURE")
        return self.done


def features_for(f, flag_mode="binary", first_packet_twice=None):
    """The 20 features of one flow. `flag_mode` may also be a profile dict (see profiles.py).
    first_packet_twice: CSV imitation (CICFlowMeter counts the first packet twice in Packet Length Mean).
    With a flag-mode string the old behaviour (True) is kept for the CSV-comparison scripts; profiles set it."""
    if isinstance(flag_mode, dict):
        first_packet_twice = flag_mode.get("first_packet_twice", False)
        flag_mode = flag_mode["flag_mode"]
    if first_packet_twice is None:
        first_packet_twice = True
    dur_us = to_us(f.last - f.first)
    dur_s = dur_us / 1_000_000
    flow_iat, fwd_iat, bwd_iat = gaps_us(f.all_t), gaps_us(f.fwd_t), gaps_us(f.bwd_t)
    ref = list(f.all_len)
    if ref and first_packet_twice:
        ref.insert(0, ref[0])   # CSV imitation only: first packet counted twice (matched 349/349 testable CSV rows)
    if flag_mode == "csv":
        # CIC CSV convention observed on SYN-flood rows (15/15 aligned flows): ACK column = 1 when a physical SYN
        # is present, SYN column = 0. Also lowered live benign false alarms 9 -> 3. Validated for TCP only.
        syn, ack = (0, min(f.syn, 1)) if f.proto == 6 else (0, 0)
    elif flag_mode == "binary":
        syn, ack = min(f.syn, 1), min(f.ack, 1)
    else:
        syn, ack = f.syn, f.ack
    nf, nb = len(f.fwd_len), len(f.bwd_len)
    return {
        "Flow Duration": dur_us,
        "Total Fwd Packets": nf, "Total Backward Packets": nb,
        "Total Length of Fwd Packets": sum(f.fwd_len),
        "Total Length of Bwd Packets": sum(f.bwd_len),
        "Flow IAT Mean": mean(flow_iat), "Packet Length Mean": mean(ref),
        "SYN Flag Count": syn, "ACK Flag Count": ack, "Protocol": f.proto,
        "Fwd Packets/s": nf / dur_s if dur_s > 0 else 0.0,
        "Bwd Packets/s": nb / dur_s if dur_s > 0 else 0.0,
        "Fwd Packet Length Mean": mean(f.fwd_len), "Bwd Packet Length Mean": mean(f.bwd_len),
        "Fwd Packet Length Std": std(f.fwd_len), "Bwd Packet Length Std": std(f.bwd_len),
        "Flow IAT Std": std(flow_iat), "Flow IAT Max": max(flow_iat) if flow_iat else 0.0,
        "Fwd IAT Mean": mean(fwd_iat), "Bwd IAT Mean": mean(bwd_iat),
    }


def diagnostics_for(row, f):
    return {
        "Row": row, "Flow ID": f.flow_id,
        "Source IP": f.source[0], "Source Port": f.source[1],
        "Destination IP": f.destination[0], "Destination Port": f.destination[1],
        "Protocol": f.proto,
        "Start Time": datetime.fromtimestamp(f.first).isoformat(),
        "End Time": datetime.fromtimestamp(f.last).isoformat(),
        "End Reason": f.end_reason, "Packet Count": len(f.all_len),
        "Scorable": int(len(f.all_len) >= 2),
        "Packet Numbers": ",".join(map(str, f.numbers)),
        "TCP Flags": ",".join(f.flagseq),
    }


def extract(pcap, args):
    table = FlowTable(args.fin_mode, args.rst_mode, args.timeout_mode, args.timeout, getattr(args, "active_timeout", None))
    total = ignored = 0
    with PcapReader(str(pcap)) as reader:
        for packet in reader:
            total += 1
            p = parse_packet(packet, total, args.payload_mode)
            if p is None:
                ignored += 1
                continue
            table.add_packet(p)
    return table.finish(), total, ignored


def apply_profile(prof):
    """Set module-level options a profile controls (integer-microsecond rounding)."""
    global ROUND_US
    ROUND_US = bool(prof.get("round_us", False))


def extract_with_profile(pcap, prof):
    """Flows of a pcap exactly as the sensor builds them with this profile (used to build training data)."""
    apply_profile(prof)
    table = FlowTable.from_profile(prof)
    total = ignored = 0
    with PcapReader(str(pcap)) as reader:
        for packet in reader:
            total += 1
            p = parse_packet(packet, total, prof["payload_mode"])
            if p is None:
                ignored += 1
                continue
            table.add_packet(p)
    return table.finish(), total, ignored


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", default="normal_traffic_5min.pcap")
    ap.add_argument("--output", default="live_flow_features_v5.csv")
    ap.add_argument("--diagnostics", default="flow_diagnostics_v5.csv")
    ap.add_argument("--fin-mode", choices=["none", "first"], default="none")
    ap.add_argument("--rst-mode", choices=["close", "ignore"], default="close")
    ap.add_argument("--timeout-mode", choices=["idle", "start"], default="idle")
    ap.add_argument("--payload-mode", choices=["scapy", "iplen"], default="scapy")
    ap.add_argument("--flag-mode", choices=["binary", "count", "csv"], default="binary")
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--round-us", action="store_true", help="round durations/IATs to integer microseconds")
    args = ap.parse_args()
    ROUND = args.round_us
    globals()["ROUND_US"] = ROUND

    pcap = Path(args.pcap)
    if not pcap.is_file():
        print("ERROR: file not found:", pcap)
        return 1
    flows, total, ignored = extract(pcap, args)

    feats = pd.DataFrame([features_for(f, args.flag_mode) for f in flows], columns=FEATURES)
    diag = pd.DataFrame([diagnostics_for(i, f) for i, f in enumerate(flows)])
    nonfinite = int((~np.isfinite(feats.to_numpy(dtype=float))).sum()) if len(feats) else 0
    feats.to_csv(args.output, index=False)
    diag.to_csv(args.diagnostics, index=False)

    print("\n=== FLOW EXTRACTION V5 ===")
    print("modes:", vars(args))
    print("Packets:", total, "| ignored:", ignored, "| flows:", len(flows))
    print("Non-finite feature values:", nonfinite)
    print("\nEnd reasons:", dict(Counter(diag["End Reason"])))
    bins = pd.cut(diag["Packet Count"], [0, 1, 2, 5, 20, float("inf")],
                  labels=["1", "2", "3-5", "6-20", ">20"])
    print("Packets per flow:", bins.value_counts().sort_index().to_dict())
    print("Scorable (>=2 packets):", int(diag["Scorable"].sum()), "of", len(diag))
    print("Saved:", args.output, "and", args.diagnostics)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
