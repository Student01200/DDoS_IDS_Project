
from scapy.all import sniff, IP, TCP, UDP

def process_packet(packet):
    if IP not in packet:
        return

    source = packet[IP].src
    destination = packet[IP].dst

    if TCP in packet:
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    else:
        return

    print(
        f"{protocol}: "
        f"{source}:{src_port} -> "
        f"{destination}:{dst_port}"
    )

print("Capturing 20 packets...")

sniff(
    prn=process_packet,
    count=20,
    store=False
)

print("Capture finished.")
