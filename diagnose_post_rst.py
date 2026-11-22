
"""Diagnose TCP packets observed shortly after RST in a PCAP.

Read-only analysis; no modifications to the extractor or model.
Usage: python diagnose_post_rst.py --pcap normal_traffic_5min.pcap --window-ms 100
"""
import argparse
import csv
from collections import defaultdict
from pathlib import Path
from scapy.all import PcapReader, IP, TCP

MOD = 2**32

def signed_seq_delta(a, b):
    return ((int(a) - int(b) + MOD // 2) % MOD) - MOD // 2

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap', default='normal_traffic_5min.pcap')
    parser.add_argument('--window-ms', type=float, default=100.0)
    parser.add_argument('--output', default='post_rst_diagnostics.csv')
    args = parser.parse_args()
    if args.window_ms <= 0:
        parser.error('--window-ms must be positive')
    path = Path(args.pcap)
    if not path.is_file():
        parser.error(f'PCAP file not found: {path}')

    # A connection key is direction-independent, but packet direction is preserved.
    last_rst = {}
    rows = []
    packets = 0
    tcp_packets = 0
    rst_packets = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            packets += 1
            if IP not in pkt or TCP not in pkt:
                continue
            tcp_packets += 1
            ip, tcp = pkt[IP], pkt[TCP]
            ts = float(pkt.time)
            src = (ip.src, int(tcp.sport))
            dst = (ip.dst, int(tcp.dport))
            key = tuple(sorted((src, dst)))
            flags = int(tcp.flags)
            seq = int(tcp.seq)
            ack = int(tcp.ack)
            payload = len(bytes(tcp.payload))
            is_rst = bool(flags & 0x04)
            prior = last_rst.get(key)
            if prior is not None:
                elapsed_ms = (ts - prior['time']) * 1000
                if 0 <= elapsed_ms <= args.window_ms and packets != prior['packet']:
                    same_direction = src == prior['src']
                    # ACK number in RST may acknowledge peer's next expected seq;
                    # compare only if RST actually carries ACK flag.
                    rst_ack_delta = (signed_seq_delta(seq, prior['ack'])
                                     if not same_direction and prior['ack_flag'] else '')
                    # Sequence number may continue in same direction as RST.
                    rst_seq_delta = (signed_seq_delta(seq, prior['seq'])
                                     if same_direction else '')
                    rows.append({
                        'RST Packet': prior['packet'],
                        'Later Packet': packets,
                        'Delay ms': round(elapsed_ms, 3),
                        'Source IP': ip.src,
                        'Source Port': int(tcp.sport),
                        'Destination IP': ip.dst,
                        'Destination Port': int(tcp.dport),
                        'Direction vs RST': 'SAME' if same_direction else 'OPPOSITE',
                        'RST Flags': prior['flags'],
                        'Later Flags': str(tcp.flags),
                        'RST Seq': prior['seq'],
                        'RST Ack': prior['ack'],
                        'Later Seq': seq,
                        'Later Ack': ack,
                        'Later Payload Bytes': payload,
                        'Later Seq - RST Ack (opposite direction)': rst_ack_delta,
                        'Later Seq - RST Seq (same direction)': rst_seq_delta,
                        'SYN on later packet': bool(flags & 0x02),
                        'Later is RST': is_rst,
                    })
            if is_rst:
                rst_packets += 1
                last_rst[key] = {
                    'packet': packets, 'time': ts, 'src': src,
                    'seq': seq, 'ack': ack, 'ack_flag': bool(flags & 0x10),
                    'flags': str(tcp.flags),
                }

    fields = ['RST Packet', 'Later Packet', 'Delay ms', 'Source IP', 'Source Port',
              'Destination IP', 'Destination Port', 'Direction vs RST', 'RST Flags',
              'Later Flags', 'RST Seq', 'RST Ack', 'Later Seq', 'Later Ack',
              'Later Payload Bytes', 'Later Seq - RST Ack (opposite direction)',
              'Later Seq - RST Seq (same direction)', 'SYN on later packet', 'Later is RST']
    with open(args.output, 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    groups = defaultdict(list)
    for row in rows:
        groups[row['RST Packet']].append(row)
    print('\n=== POST-RST DIAGNOSTICS ===')
    print('All packets:', packets)
    print('TCP packets:', tcp_packets)
    print('RST packets:', rst_packets)
    print(f'Later TCP packets within {args.window_ms:g} ms of RST:', len(rows))
    print('RST packets with at least one later match:', len(groups))
    print('Rows with later payload:', sum(r['Later Payload Bytes'] > 0 for r in rows))
    print('\nFirst 20 matched packets:')
    for row in rows[:20]:
        print(f"RST #{row['RST Packet']} -> #{row['Later Packet']}: "
              f"{row['Delay ms']} ms, {row['Direction vs RST']}, "
              f"flags={row['Later Flags']}, payload={row['Later Payload Bytes']}, "
              f"seq-rst_ack={row['Later Seq - RST Ack (opposite direction)']}")
    print('\nSaved:', args.output)
    print('NOTE: Same 4-tuple and nearby sequence numbers suggest association,')
    print('but do NOT prove the later packet belongs to the same TCP connection.')

if __name__ == '__main__':
    main()
