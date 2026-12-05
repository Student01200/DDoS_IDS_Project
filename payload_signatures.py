"""usage: python payload_signatures.py SLICE.pcap [--victim IP] [--attacker IP] [--limit 60000]
Identifies what the packets of a slice REALLY are (from payload bytes), independent of the dataset's time-based labels.
Signatures: NTP (mode 6/7 or 48-byte mode 3/4), SNMP (BER, community string), LDAP/CLDAP (BER, LDAP op tag), SSDP (HTTP/1.1 200,
NOTIFY, M-SEARCH), NetBIOS (encoded wildcard name), MSSQL (SQL Browser 'ServerName;'), TFTP (opcodes 1-5), DNS (QR + 1 question),
ZERO_UDP (all-zero payload), UDP_OTHER, TCP_SYN, TCP_OTHER, ICMP/other ignored. Prints the share of each signature."""
import argparse
from collections import Counter
from scapy.all import PcapReader, IP, UDP, TCP


def ber_tag_after_msgid(b):
    """For BER SEQUENCE: 30 <len> 02 01 <id> <tag>. Returns tag or None."""
    if len(b) < 8 or b[0] != 0x30:
        return None
    i = 2
    if b[1] & 0x80:
        i += b[1] & 0x7F
    if len(b) > i + 3 and b[i] == 0x02 and b[i + 1] == 0x01:
        return b[i + 3]
    return None


def classify_udp(b):
    n = len(b)
    if n == 0:
        return "UDP_EMPTY"
    if n >= 100 and not any(b[:64]) and not any(b[-64:]) and b.count(0) == n:
        return "ZERO_UDP"
    if b.startswith((b"HTTP/1.1 200", b"NOTIFY ", b"M-SEARCH")):
        return "SSDP"
    if b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" in b:
        return "NetBIOS"
    if b[0] == 0x05 and b"ServerName;" in b[:120]:
        return "MSSQL"
    tag = ber_tag_after_msgid(b)
    if tag is not None:
        if tag in (0x04, 0xA0, 0xA1, 0xA2, 0xA3, 0xA5, 0xA7):   # SNMP: community string follows version
            return "SNMP"
        if tag in (0x60, 0x61, 0x63, 0x64, 0x65, 0x73, 0x77):   # LDAP ops (bind/search/result/entry/done)
            return "LDAP"
    mode = b[0] & 0x07
    if (mode in (6, 7) and b[0] & 0x80 and n >= 8) or (mode in (3, 4) and n == 48):
        return "NTP"
    if n >= 4 and b[0] == 0 and b[1] in (1, 2, 3, 4, 5) and n <= 516:
        return "TFTP"
    if n >= 12 and (b[2] & 0x80) and int.from_bytes(b[4:6], "big") == 1 and int.from_bytes(b[6:8], "big") >= 1 \
            and 0 < b[12] < 64:
        return "DNS"
    return "UDP_OTHER"


def classify(p):
    if UDP in p:
        return classify_udp(bytes(p[UDP].payload))
    if TCP in p:
        f = int(p[TCP].flags)
        return "TCP_SYN" if (f & 0x02 and not f & 0x10) else ("TCP_RST" if f & 0x04 else "TCP_OTHER")
    return None


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("--victim"); ap.add_argument("--attacker")
    ap.add_argument("--limit", type=int, default=60000)
    a = ap.parse_args()
    c, k = Counter(), 0
    with PcapReader(a.pcap) as r:
        for p in r:
            if IP not in p:
                continue
            if a.victim and p[IP].dst != a.victim:
                continue
            if a.attacker and p[IP].src != a.attacker:
                continue
            s = classify(p)
            if s:
                c[s] += 1; k += 1
            if k >= a.limit:
                break
    tot = sum(c.values()) or 1
    print(a.pcap.split("/")[-1], "| packets", tot, "|", ", ".join(f"{s} {v/tot:.1%}" for s, v in c.most_common(6)))
