
from scapy.all import sniff, wrpcap, IP, TCP, UDP
from pathlib import Path

OUTPUT_FILE = Path("live_capture.pcap")
CAPTURE_SECONDS = 30

print("Capturing network traffic...")
print(f"Duration: {CAPTURE_SECONDS} seconds")

packets = sniff(
    filter="tcp or udp",
    timeout=CAPTURE_SECONDS,
    store=True
)

# Keep IPv4 TCP/UDP packets
packets = [
    packet for packet in packets
    if IP in packet and (TCP in packet or UDP in packet)
]

if packets:
    wrpcap(str(OUTPUT_FILE), packets)

    print("\n=== CAPTURE RESULTS ===")
    print("Packets captured:", len(packets))
    print("File saved:", OUTPUT_FILE.resolve())
    print(
        "File size:",
        OUTPUT_FILE.stat().st_size,
        "bytes"
    )
else:
    print("No matching packets captured.")

print("\n=== FINISHED ===")
