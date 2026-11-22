
from scapy.all import sniff, IP, TCP, UDP

CAPTURE_SECONDS = 30


def start_live_capture(packet_handler, duration=CAPTURE_SECONDS):
    """
    Capture live IPv4 TCP/UDP packets.

    packet_handler:
        Function that receives each captured packet.
    """

    statistics = {
        "total": 0,
        "tcp": 0,
        "udp": 0,
    }

    def handle_packet(packet):
        if IP not in packet:
            return

        if TCP in packet:
            statistics["tcp"] += 1
        elif UDP in packet:
            statistics["udp"] += 1
        else:
            return

        statistics["total"] += 1

        packet_handler(packet)

    print("Starting live capture...")
    print("Duration:", duration, "seconds")

    sniff(
        filter="ip and (tcp or udp)",
        prn=handle_packet,
        store=False,
        timeout=duration,
    )

    print("\n=== CAPTURE SUMMARY ===")
    print("Total packets:", statistics["total"])
    print("TCP packets:", statistics["tcp"])
    print("UDP packets:", statistics["udp"])
    print("Capture finished.")

    return statistics


if __name__ == "__main__":

    def test_handler(packet):
        pass

    start_live_capture(test_handler)
