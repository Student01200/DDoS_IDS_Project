
import csv
from collections import defaultdict

from scapy.all import PcapReader, IP, TCP


PCAP_FILE = "normal_traffic_5min.pcap"
OUTPUT_FILE = "closed_tcp_diagnostics_v6.csv"

WINDOW_SECONDS = 0.1


def connection_key(src, sport, dst, dport):
    endpoints = sorted([
        (src, sport),
        (dst, dport),
    ])

    return tuple(endpoints)


def main():
    closed = defaultdict(list)
    records = []

    total_packets = 0
    rst_count = 0
    candidate_count = 0

    with PcapReader(PCAP_FILE) as packets:
        for packet_number, packet in enumerate(packets, start=1):
            total_packets += 1

            if IP not in packet or TCP not in packet:
                continue

            ip = packet[IP]
            tcp = packet[TCP]

            timestamp = float(packet.time)

            src = (ip.src, int(tcp.sport))
            dst = (ip.dst, int(tcp.dport))

            key = connection_key(
                ip.src,
                int(tcp.sport),
                ip.dst,
                int(tcp.dport),
            )

            flags = int(tcp.flags)

            is_syn = bool(flags & 0x02)
            is_fin = bool(flags & 0x01)
            is_ack = bool(flags & 0x10)
            is_rst = bool(flags & 0x04)

            seq = int(tcp.seq)
            ack = int(tcp.ack)

            payload_length = len(bytes(tcp.payload))

            previous_closures = closed[key]

            # A SYN without ACK is treated as a possible
            # new connection attempt.
            if is_syn and not is_ack:
                previous_closures.clear()

            # Examine packets following an earlier RST.
            if not is_rst:
                for closure in reversed(previous_closures):
                    elapsed = timestamp - closure["time"]

                    if elapsed < 0:
                        continue

                    if elapsed > WINDOW_SECONDS:
                        break

                    same_direction = src == closure["source"]

                    if same_direction:
                        seq_reference = closure["seq"]
                        ack_reference = closure["ack"]
                    else:
                        seq_reference = closure["ack"]
                        ack_reference = closure["seq"]

                    seq_difference = (
                        seq - seq_reference
                    ) % (2 ** 32)

                    ack_difference = (
                        ack - ack_reference
                    ) % (2 ** 32)

                    records.append({
                        "Packet Number": packet_number,
                        "RST Packet": closure["packet_number"],
                        "Delay Seconds": round(elapsed, 6),
                        "Direction": (
                            "SAME"
                            if same_direction
                            else "OPPOSITE"
                        ),
                        "Flags": str(tcp.flags),
                        "SEQ": seq,
                        "ACK": ack,
                        "RST SEQ": closure["seq"],
                        "RST ACK": closure["ack"],
                        "SEQ Difference": seq_difference,
                        "ACK Difference": ack_difference,
                        "Payload Length": payload_length,
                        "Has FIN": is_fin,
                        "Has ACK": is_ack,
                    })

                    candidate_count += 1

                    # Use the most recent matching RST.
                    break

            if is_rst:
                rst_count += 1

                previous_closures.append({
                    "packet_number": packet_number,
                    "time": timestamp,
                    "source": src,
                    "destination": dst,
                    "seq": seq,
                    "ack": ack,
                })

    fieldnames = [
        "Packet Number",
        "RST Packet",
        "Delay Seconds",
        "Direction",
        "Flags",
        "SEQ",
        "ACK",
        "RST SEQ",
        "RST ACK",
        "SEQ Difference",
        "ACK Difference",
        "Payload Length",
        "Has FIN",
        "Has ACK",
    ]

    with open(
        OUTPUT_FILE,
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(records)

    print("\n=== CLOSED TCP DIAGNOSTICS V6 ===")
    print("Total packets:", total_packets)
    print("RST packets:", rst_count)
    print("Candidate packets:", candidate_count)

    print("\n=== TARGET PACKETS ===")

    targets = {
        2191, 2192, 2533,
        6189, 6200, 6202, 6206, 6207
    }

    for record in records:
        if record["Packet Number"] in targets:
            print(record)

    print("\nSaved:", OUTPUT_FILE)
    print("DONE")


if __name__ == "__main__":
    main()
