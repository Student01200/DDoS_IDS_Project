
import argparse
import math
import statistics
from pathlib import Path
from datetime import datetime

import pandas as pd
from scapy.all import PcapReader, IP, TCP, UDP


FLOW_TIMEOUT = 120.0

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow IAT Mean",
    "Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "Protocol",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Std",
    "Flow IAT Std",
    "Flow IAT Max",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
]


def mean(values):
    return statistics.mean(values) if values else 0.0


def std(values):
    return statistics.stdev(values) if len(values) > 1 else 0.0


def gaps_us(times):
    return [
        max(0.0, (times[i] - times[i - 1]) * 1_000_000)
        for i in range(1, len(times))
    ]


def new_flow(protocol, src, dst, timestamp, flow_id):
    return {
        "flow_id": flow_id,
        "protocol": protocol,
        "source": src,
        "destination": dst,
        "first_time": timestamp,
        "last_time": timestamp,
        "fwd_lengths": [],
        "bwd_lengths": [],
        "all_lengths": [],
        "fwd_times": [],
        "bwd_times": [],
        "all_times": [],
        "syn_count": 0,
        "ack_count": 0,
        "tcp_flags": [],
        "packet_numbers": [],
        "end_reason": "",
    }


def get_packet_info(packet):
    if IP not in packet:
        return None

    if TCP in packet:
        protocol = 6
        layer = packet[TCP]
    elif UDP in packet:
        protocol = 17
        layer = packet[UDP]
    else:
        return None

    src = (packet[IP].src, int(layer.sport))
    dst = (packet[IP].dst, int(layer.dport))

    payload_length = len(bytes(layer.payload))
    timestamp = float(packet.time)

    if not math.isfinite(timestamp):
        return None

    return protocol, src, dst, payload_length, timestamp, layer


def extract_flows(pcap_file):
    active = {}
    completed = []

    total_packets = 0
    ignored_packets = 0
    flow_counter = 0

    with PcapReader(str(pcap_file)) as packets:
        for packet in packets:
            total_packets += 1

            info = get_packet_info(packet)

            if info is None:
                ignored_packets += 1
                continue

            protocol, src, dst, payload_length, timestamp, layer = info

            key = (protocol, *sorted((src, dst)))

            if key in active:
                previous = active[key]
                idle_time = timestamp - previous["last_time"]

                if idle_time > FLOW_TIMEOUT or idle_time < 0:
                    previous["end_reason"] = "TIMEOUT"
                    completed.append(active.pop(key))

            if key not in active:
                flow_counter += 1
                active[key] = new_flow(
                    protocol, src, dst, timestamp, flow_counter
                )

            flow = active[key]

            flow["all_lengths"].append(payload_length)
            flow["all_times"].append(timestamp)
            flow["packet_numbers"].append(total_packets)

            if src == flow["source"]:
                flow["fwd_lengths"].append(payload_length)
                flow["fwd_times"].append(timestamp)
            else:
                flow["bwd_lengths"].append(payload_length)
                flow["bwd_times"].append(timestamp)

            if protocol == 6:
                flags = int(layer.flags)

                if flags & 0x02:
                    flow["syn_count"] += 1

                if flags & 0x10:
                    flow["ack_count"] += 1

                flow["tcp_flags"].append(str(layer.flags))

            flow["last_time"] = timestamp

            if protocol == 6 and int(layer.flags) & 0x04:
                flow["end_reason"] = "RST"
                completed.append(active.pop(key))

    for flow in active.values():
        flow["end_reason"] = "END_OF_CAPTURE"
        completed.append(flow)

    return completed, total_packets, ignored_packets


def features_for(flow):
    fwd = flow["fwd_lengths"]
    bwd = flow["bwd_lengths"]
    all_lengths = flow["all_lengths"]

    duration_seconds = max(
        0.0,
        flow["last_time"] - flow["first_time"]
    )

    duration_us = duration_seconds * 1_000_000

    flow_iat = gaps_us(flow["all_times"])
    fwd_iat = gaps_us(flow["fwd_times"])
    bwd_iat = gaps_us(flow["bwd_times"])

    fwd_packets = len(fwd)
    bwd_packets = len(bwd)

    reference_lengths = list(all_lengths)

    if reference_lengths:
        reference_lengths.insert(0, reference_lengths[0])

    return {
        "Flow Duration": duration_us,
        "Total Fwd Packets": fwd_packets,
        "Total Backward Packets": bwd_packets,
        "Total Length of Fwd Packets": sum(fwd),
        "Total Length of Bwd Packets": sum(bwd),
        "Flow IAT Mean": mean(flow_iat),
        "Packet Length Mean": mean(reference_lengths),
        "SYN Flag Count": flow["syn_count"],
        "ACK Flag Count": flow["ack_count"],
        "Protocol": flow["protocol"],
        "Fwd Packets/s": (
            fwd_packets / duration_seconds
            if duration_seconds > 0 else 0.0
        ),
        "Bwd Packets/s": (
            bwd_packets / duration_seconds
            if duration_seconds > 0 else 0.0
        ),
        "Fwd Packet Length Mean": mean(fwd),
        "Bwd Packet Length Mean": mean(bwd),
        "Fwd Packet Length Std": std(fwd),
        "Bwd Packet Length Std": std(bwd),
        "Flow IAT Std": std(flow_iat),
        "Flow IAT Max": max(flow_iat) if flow_iat else 0.0,
        "Fwd IAT Mean": mean(fwd_iat),
        "Bwd IAT Mean": mean(bwd_iat),
    }


def diagnostics_for(flow):
    src_ip, src_port = flow["source"]
    dst_ip, dst_port = flow["destination"]

    return {
        "Flow ID": flow["flow_id"],
        "Source IP": src_ip,
        "Source Port": src_port,
        "Destination IP": dst_ip,
        "Destination Port": dst_port,
        "Protocol": flow["protocol"],
        "Start Time": datetime.fromtimestamp(
            flow["first_time"]
        ).isoformat(),
        "End Time": datetime.fromtimestamp(
            flow["last_time"]
        ).isoformat(),
        "End Reason": flow["end_reason"],
        "Packet Count": len(flow["all_lengths"]),
        "Packet Numbers": ",".join(
            str(n) for n in flow["packet_numbers"]
        ),
        "TCP Flags": ",".join(flow["tcp_flags"]),
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--pcap",
        default="normal_traffic_5min.pcap"
    )

    parser.add_argument(
        "--output",
        default="live_flow_features_v4.csv"
    )

    parser.add_argument(
        "--diagnostics",
        default="flow_diagnostics_v4.csv"
    )

    args = parser.parse_args()

    pcap_path = Path(args.pcap)

    if not pcap_path.is_file():
        print(f"ERROR: File not found: {pcap_path}")
        return 1

    flows, total_packets, ignored_packets = extract_flows(
        pcap_path
    )

    feature_rows = [features_for(flow) for flow in flows]
    diagnostic_rows = [diagnostics_for(flow) for flow in flows]

    features_df = pd.DataFrame(
        feature_rows, columns=FEATURES
    )

    diagnostics_df = pd.DataFrame(diagnostic_rows)

    features_df = features_df.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    if features_df.isna().any().any():
        print("WARNING: Invalid feature values found")
        features_df = features_df.fillna(0)

    features_df.to_csv(args.output, index=False)
    diagnostics_df.to_csv(args.diagnostics, index=False)

    print("\n=== FLOW EXTRACTION V4 ===")
    print("Packets:", total_packets)
    print("Ignored packets:", ignored_packets)
    print("Flows:", len(flows))
    print("Features:", len(FEATURES))
    print("Missing values:", int(features_df.isna().sum().sum()))

    print("\n=== END REASONS ===")
    if not diagnostics_df.empty:
        print(
            diagnostics_df["End Reason"]
            .value_counts()
            .to_string()
        )

    print("\nSaved:", args.output)
    print("Saved:", args.diagnostics)
    print("DONE")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
