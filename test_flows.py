
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import time

flows = defaultdict(list)


def process_packet(packet):
    if IP not in packet:
        return

    if TCP in packet:
        protocol = 6
        transport = packet[TCP]
    elif UDP in packet:
        protocol = 17
        transport = packet[UDP]
    else:
        return

    src = packet[IP].src
    dst = packet[IP].dst

    sport = transport.sport
    dport = transport.dport

    # Use a common key for both directions
    endpoint_a = (src, sport)
    endpoint_b = (dst, dport)

    key = (
        protocol,
        *sorted([endpoint_a, endpoint_b])
    )

    flows[key].append({
        "timestamp": float(packet.time),
        "length": len(packet),
        "source": src,
        "destination": dst
    })


print("Capturing traffic for 30 seconds...")

sniff(
    prn=process_packet,
    timeout=30,
    store=False,
    filter="tcp or udp"
)

print("\n=== FLOW RESULTS ===")

for key, packets in flows.items():

    timestamps = [
        p["timestamp"] for p in packets
    ]

    duration = (
        max(timestamps) - min(timestamps)
    ) * 1_000_000

    total_packets = len(packets)

    total_bytes = sum(
        p["length"] for p in packets
    )

    print("\nFlow:", key)
    print("Packets:", total_packets)
    print("Bytes:", total_bytes)
    print(
        "Duration (microseconds):",
        round(duration, 2)
    )

print("\nTotal flows:", len(flows))
print("=== FINISHED ===")
