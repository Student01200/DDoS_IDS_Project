from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict

flows = {}

def process_packet(packet):
    if IP not in packet:
        return

    if TCP in packet:
        protocol = 6
        layer = packet[TCP]
    elif UDP in packet:
        protocol = 17
        layer = packet[UDP]
    else:
        return

    src = (packet[IP].src, layer.sport)
    dst = (packet[IP].dst, layer.dport)

    key = (protocol, *sorted([src, dst]))

    if key not in flows:
        flows[key] = {
            "forward": src,
            "backward": dst,
            "fwd_packets": 0,
            "bwd_packets": 0,
            "first_time": float(packet.time),
            "last_time": float(packet.time),
        }

    flow = flows[key]

    if src == flow["forward"]:
        flow["fwd_packets"] += 1
    else:
        flow["bwd_packets"] += 1

    flow["last_time"] = float(packet.time)


print("Capturing traffic for 30 seconds...")

sniff(
    prn=process_packet,
    timeout=30,
    store=False,
    filter="tcp or udp"
)

print("\n=== BIDIRECTIONAL FLOWS ===")

for key, flow in flows.items():

    duration = (
        flow["last_time"] - flow["first_time"]
    ) * 1_000_000

    print("\nFlow:", key)
    print("Forward packets:", flow["fwd_packets"])
    print("Backward packets:", flow["bwd_packets"])
    print("Duration (us):", round(duration, 2))

print("\nTotal flows:", len(flows))
print("=== FINISHED ===")

        