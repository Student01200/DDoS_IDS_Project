
from scapy.all import sniff, IP, TCP, UDP

packet_count = 0

def process_packet(packet):
    global packet_count

    if IP not in packet:
        return

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    else:
        return

    packet_count += 1

    print(
        f"Packet #{packet_count} | "
        f"Protocol: {protocol} | "
        f"Source Port: {source_port} | "
        f"Destination Port: {destination_port}"
    )


print("Starting live capture for 30 seconds...")

sniff(
    filter="ip and (tcp or udp)",
    prn=process_packet,
    store=False,
    timeout=30
)

print("\nCapture finished.")
print("Total TCP/UDP packets:", packet_count)
