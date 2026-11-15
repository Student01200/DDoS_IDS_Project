
from scapy.all import PcapReader, IP, TCP, UDP

PCAP_FILE = "live_capture.pcap"

flows = {}
completed_flows = []
FLOW_TIMEOUT = 120

with PcapReader(PCAP_FILE) as packets:
    for packet in packets:
        if IP not in packet:
            continue

        if TCP in packet:
            protocol = 6
            layer = packet[TCP]
        elif UDP in packet:
            protocol = 17
            layer = packet[UDP]
        else:
            continue

        src = (packet[IP].src, layer.sport)
        dst = (packet[IP].dst, layer.dport)

        key = (protocol, *sorted([src, dst]))

        current_time = float(packet.time)

        if key in flows:
            elapsed = current_time - flows[key]["last_time"]

            if elapsed > FLOW_TIMEOUT:
                completed_flows.append(flows.pop(key))

        if key not in flows:
            flows[key] = {
                "protocol": protocol,
                "source": src,
                "destination": dst,
                "forward": src,
                "fwd_packets": 0,
                "bwd_packets": 0,
                "fwd_lengths": [],
                "bwd_lengths": [],
                "all_lengths": [],
                "fwd_times": [],
                "bwd_times": [],
                "all_times": [],
                "syn_count": 0,
                "ack_count": 0,
                "first_time": float(packet.time),
                "last_time": float(packet.time),
            }

        flow = flows[key]

        packet_length = len(bytes(layer.payload))
        packet_time = float(packet.time)

        flow["all_lengths"].append(packet_length)
        flow["all_times"].append(packet_time)

        if src == flow["forward"]:
            flow["fwd_packets"] += 1
            flow["fwd_lengths"].append(packet_length)
            flow["fwd_times"].append(packet_time)
        else:
            flow["bwd_packets"] += 1
            flow["bwd_lengths"].append(packet_length)
            flow["bwd_times"].append(packet_time)

        if TCP in packet:
            flags = packet[TCP].flags

            if flags & 0x02:
                flow["syn_count"] += 1

            if flags & 0x10:
                flow["ack_count"] += 1

        flow["last_time"] = packet_time

completed_flows.extend(flows.values())
print("Completed flows:", len(completed_flows))
print("\n=== FLOW EXTRACTION RESULTS ===")

for key, flow in list(flows.items())[:5]:
    duration = (
        flow["last_time"] - flow["first_time"]
    ) * 1_000_000

    print("\nFlow:", key)
    print("Forward packets:", flow["fwd_packets"])
    print("Backward packets:", flow["bwd_packets"])
    print("Duration (microseconds):", round(duration, 2))

print("\nTotal flows:", len(flows))

previous_time = None
out_of_order = 0
total_packets = 0

with PcapReader(PCAP_FILE) as packets:
    for packet in packets:
        current_time = float(packet.time)
        total_packets += 1

        if previous_time is not None:
            if current_time < previous_time:
                out_of_order += 1

        previous_time = current_time

print("\n=== TIMESTAMP CHECK ===")
print("Total packets:", total_packets)
print("Out-of-order packets:", out_of_order)
print("\n=== FIRST FLOW DETAILS ===")

flow = completed_flows[0]

print("Forward lengths:", flow["fwd_lengths"])
print("Backward lengths:", flow["bwd_lengths"])
print("All packet lengths:", flow["all_lengths"])

print("Forward timestamps:", len(flow["fwd_times"]))
print("Backward timestamps:", len(flow["bwd_times"]))

print("SYN count:", flow["syn_count"])
print("ACK count:", flow["ack_count"])

print("\n=== FIRST FLOW FEATURES ===")

flow = completed_flows[0]

duration_us = (
    flow["last_time"] - flow["first_time"]
) * 1_000_000

total_fwd_packets = flow["fwd_packets"]
total_bwd_packets = flow["bwd_packets"]

total_fwd_length = sum(flow["fwd_lengths"])
total_bwd_length = sum(flow["bwd_lengths"])

print("Flow Duration:", round(duration_us, 2))
print("Total Fwd Packets:", total_fwd_packets)
print("Total Backward Packets:", total_bwd_packets)
print("Total Length of Fwd Packets:", total_fwd_length)
print("Total Length of Bwd Packets:", total_bwd_length)

import statistics

print("\n=== FLOW IAT FEATURES ===")

flow = completed_flows[0]

times = flow["all_times"]

iat_values = [
    (times[i] - times[i - 1]) * 1_000_000
    for i in range(1, len(times))
]

flow_iat_mean = (
    statistics.mean(iat_values)
    if iat_values else 0
)

flow_iat_std = (
    statistics.stdev(iat_values)
    if len(iat_values) > 1 else 0
)

print("IAT values:", [round(x, 2) for x in iat_values])
print("Flow IAT Mean:", round(flow_iat_mean, 2))
print("Flow IAT Std:", round(flow_iat_std, 2))

flow_iat_max = max(iat_values) if iat_values else 0

print("\n=== FLOW IAT MAX ===")
print("Flow IAT Max:", round(flow_iat_max, 2))

print("\n=== PACKET LENGTH MEAN FEATURES ===")

flow = completed_flows[0]

packet_length_mean = (
    statistics.mean(flow["all_lengths"])
    if flow["all_lengths"] else 0
)

fwd_packet_length_mean = (
    statistics.mean(flow["fwd_lengths"])
    if flow["fwd_lengths"] else 0
)

bwd_packet_length_mean = (
    statistics.mean(flow["bwd_lengths"])
    if flow["bwd_lengths"] else 0
)

print("Packet Length Mean:", round(packet_length_mean, 2))
print("Fwd Packet Length Mean:", round(fwd_packet_length_mean, 2))
print("Bwd Packet Length Mean:", round(bwd_packet_length_mean, 2))

print("\n=== PACKET LENGTH STD FEATURES ===")

flow = completed_flows[0]

fwd_packet_length_std = (
    statistics.stdev(flow["fwd_lengths"])
    if len(flow["fwd_lengths"]) > 1 else 0
)

bwd_packet_length_std = (
    statistics.stdev(flow["bwd_lengths"])
    if len(flow["bwd_lengths"]) > 1 else 0
)

print("Fwd Packet Length Std:", round(fwd_packet_length_std, 2))
print("Bwd Packet Length Std:", round(bwd_packet_length_std, 2))

print("\n=== PACKETS PER SECOND FEATURES ===")

flow = completed_flows[0]

duration_seconds = flow["last_time"] - flow["first_time"]

if duration_seconds > 0:
    fwd_packets_per_second = flow["fwd_packets"] / duration_seconds
    bwd_packets_per_second = flow["bwd_packets"] / duration_seconds
else:
    fwd_packets_per_second = 0
    bwd_packets_per_second = 0

print("Fwd Packets/s:", round(fwd_packets_per_second, 2))
print("Bwd Packets/s:", round(bwd_packets_per_second, 2))

print("\n=== DIRECTIONAL IAT FEATURES ===")

flow = completed_flows[0]

fwd_times = flow["fwd_times"]
bwd_times = flow["bwd_times"]

fwd_iat = [
    (fwd_times[i] - fwd_times[i - 1]) * 1_000_000
    for i in range(1, len(fwd_times))
]

bwd_iat = [
    (bwd_times[i] - bwd_times[i - 1]) * 1_000_000
    for i in range(1, len(bwd_times))
]

fwd_iat_mean = statistics.mean(fwd_iat) if fwd_iat else 0
bwd_iat_mean = statistics.mean(bwd_iat) if bwd_iat else 0

print("Fwd IAT values:", [round(x, 2) for x in fwd_iat])
print("Bwd IAT values:", [round(x, 2) for x in bwd_iat])

print("Fwd IAT Mean:", round(fwd_iat_mean, 2))
print("Bwd IAT Mean:", round(bwd_iat_mean, 2))

def calculate_flow_features(flow, protocol):
    import statistics

    def mean(values):
        return statistics.mean(values) if values else 0

    def std(values):
        return statistics.stdev(values) if len(values) > 1 else 0

    def iat(times):
        return [
            (times[i] - times[i - 1]) * 1_000_000
            for i in range(1, len(times))
        ]

    duration_seconds = flow["last_time"] - flow["first_time"]
    duration_us = duration_seconds * 1_000_000

    flow_iat = iat(flow["all_times"])
    fwd_iat = iat(flow["fwd_times"])
    bwd_iat = iat(flow["bwd_times"])

    return {
        "Flow Duration": duration_us,
        "Total Fwd Packets": flow["fwd_packets"],
        "Total Backward Packets": flow["bwd_packets"],
        "Total Length of Fwd Packets": sum(flow["fwd_lengths"]),
        "Total Length of Bwd Packets": sum(flow["bwd_lengths"]),
        "Flow IAT Mean": mean(flow_iat),
        "Packet Length Mean": mean(flow["all_lengths"]),
        "SYN Flag Count": flow["syn_count"],
        "ACK Flag Count": flow["ack_count"],
        "Protocol": protocol,
        "Fwd Packets/s": (
            flow["fwd_packets"] / duration_seconds
            if duration_seconds > 0 else 0
        ),
        "Bwd Packets/s": (
            flow["bwd_packets"] / duration_seconds
            if duration_seconds > 0 else 0
        ),
        "Fwd Packet Length Mean": mean(flow["fwd_lengths"]),
        "Bwd Packet Length Mean": mean(flow["bwd_lengths"]),
        "Fwd Packet Length Std": std(flow["fwd_lengths"]),
        "Bwd Packet Length Std": std(flow["bwd_lengths"]),
        "Flow IAT Std": std(flow_iat),
        "Flow IAT Max": max(flow_iat) if flow_iat else 0,
        "Fwd IAT Mean": mean(fwd_iat),
        "Bwd IAT Mean": mean(bwd_iat),
    }


print("\n=== ALL FLOWS FEATURES ===")

all_features = []
print("\n=== SUSPICIOUS FLOW DETAILS ===")

for i in [7, 11, 30, 33, 35]:
    if i < len(completed_flows):
        flow = completed_flows[i]

        print(f"\nFlow index: {i}")
        print("Source:", flow["source"])
        print("Destination:", flow["destination"])
        print("Protocol:", flow["protocol"])
        print("Forward packets:", flow["fwd_packets"])
        print("Backward packets:", flow["bwd_packets"])

for flow in completed_flows:
    features = calculate_flow_features(
        flow,
        flow["protocol"]
    )
    all_features.append(features)

print("Completed flows:", len(completed_flows))
print("Extracted feature rows:", len(all_features))

if all_features:
    print("\nFirst flow features:")
    for name, value in all_features[0].items():
        print(f"{name}: {value}")

import pandas as pd

OUTPUT_FILE = "live_flow_features.csv"

df = pd.DataFrame(all_features)

df.to_csv(OUTPUT_FILE, index=False)

print("\n=== CSV EXPORT ===")
print("Saved file:", OUTPUT_FILE)
print("Rows:", len(df))
print("Columns:", len(df.columns))
print("Missing values:", int(df.isna().sum().sum()))
print("Infinite values:", int(
    df.select_dtypes(include="number")
      .isin([float("inf"), float("-inf")])
      .sum().sum()
))
