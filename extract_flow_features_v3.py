
import argparse
import math
import statistics
from pathlib import Path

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


def new_flow(protocol, src, dst, timestamp):
    return {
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

    # TCP/UDP application payload, not the full IP packet.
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

    with PcapReader(str(pcap_file)) as packets:
        for packet in packets:
            total_packets += 1

            info = get_packet_info(packet)

            if info is None:
                ignored_packets += 1
                continue

            protocol, src, dst, payload_length, timestamp, layer = info

            # Both directions belong to the same flow.
            key = (protocol, *sorted((src, dst)))

            if key in active:
                previous = active[key]

                idle_time = timestamp - previous["last_time"]

                # Close flow after inactivity.
                if idle_time > FLOW_TIMEOUT or idle_time < 0:
                    completed.append(active.pop(key))

            if key not in active:
                active[key] = new_flow(
                    protocol, src, dst, timestamp
                )

            flow = active[key]

            flow["all_lengths"].append(payload_length)
            flow["all_times"].append(timestamp)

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

            flow["last_time"] = timestamp

            # TCP RST terminates the flow.
            # FIN handling requires more detailed connection state.
            if protocol == 6 and int(layer.flags) & 0x04:
                completed.append(active.pop(key))

    completed.extend(active.values())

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

    # Reference BasicFlow.java may count the first packet
    # twice in its flow-length statistics.
    # This affects Packet Length Mean only here.
    reference_lengths = list(all_lengths)

    if reference_lengths:
        reference_lengths.insert(0, reference_lengths[0])

    result = {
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

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Extract 20 flow features from a PCAP file."
    )

    parser.add_argument(
        "--pcap",
        default="live_capture.pcap",
        help="Input PCAP file"
    )

    parser.add_argument(
        "--output",
        default="live_flow_features_v3.csv",
        help="Output CSV file"
    )

    args = parser.parse_args()

    pcap_path = Path(args.pcap)

    if not pcap_path.is_file():
        print(f"ERROR: PCAP file not found: {pcap_path}")
        return 1

    print("=== FLOW FEATURE EXTRACTION ===", flush=True)
    print(f"Input: {pcap_path}", flush=True)

    try:
        flows, total_packets, ignored_packets = extract_flows(
            pcap_path
        )
    except Exception as error:
        print(f"ERROR reading PCAP: {error}", flush=True)
        return 1

    print(f"Packets: {total_packets}")
    print(f"Ignored packets: {ignored_packets}")
    print(f"Flows: {len(flows)}")

    rows = [features_for(flow) for flow in flows]

    df = pd.DataFrame(rows, columns=FEATURES)

    df = df.replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    missing = int(df.isna().sum().sum())

    if missing:
        print(f"WARNING: {missing} invalid feature values")
        df = df.fillna(0)

    try:
        df.to_csv(args.output, index=False)
    except Exception as error:
        print(f"ERROR saving CSV: {error}", flush=True)
        return 1

    print(f"Saved: {args.output}")
    print(f"Rows: {len(df)}")
    print(f"Columns: {len(df.columns)}")
    print(f"Missing values: {int(df.isna().sum().sum())}")

    if not df.empty:
        print("\n=== FIRST FLOW FEATURES ===")

        for name, value in df.iloc[0].items():
            print(f"{name}: {value}")
    else:
        print("No supported TCP/UDP flows found.")

    print("\nDONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
