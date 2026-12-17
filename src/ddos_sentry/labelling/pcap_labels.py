"""Labels flows from the PCAP side, so training data comes from the same extractor the sensor runs.

  payload  - CICDDoS2019: flows that involve the attacker get the class of the payload signature that most of their
             attacker packets carry (NTP, SNMP, LDAP, ... TCP_SYN -> Syn, ZERO_UDP -> UDPLag). Other flows are BENIGN.
             A flow whose attacker packets carry no known signature is DROPPED and counted, never guessed.
  capture  - our lab: one attack per capture, so every flow that involves the attacker gets the capture's label.
  benign   - a capture with no attack: every flow is BENIGN.
  csv_join - corrected CIC-IDS2017: join our flows to the corrected CSV on 5-tuple + time (labelling/csv_join.py)."""
from collections import Counter

from scapy.all import IP, PcapReader

from ddos_sentry.features import extractor as v5
from ddos_sentry.labelling.payload_signatures import classify

SIG2CLASS = {"NTP": "NTP", "DNS": "DNS", "LDAP": "LDAP", "MSSQL": "MSSQL", "NetBIOS": "NetBIOS", "SNMP": "SNMP",
             "SSDP": "SSDP", "TFTP": "TFTP", "TCP_SYN": "Syn", "ZERO_UDP": "UDPLag"}
MIN_SHARE = 0.6        # the top signature must hold this share of a flow's attacker packets


def extract_labelled(pcap, prof, method, attackers=(), label=None, csv_index=None):
    """Returns (flows, labels, stats). labels[i] is a class name or None (= drop: label unknown)."""
    v5.apply_profile(prof)
    table = v5.FlowTable.from_profile(prof)
    sigs = {}                                   # flow_id -> Counter of attacker-packet signatures
    attackers = set(attackers)
    total = ignored = 0
    with PcapReader(str(pcap)) as rd:
        for pkt in rd:
            total += 1
            p = v5.parse_packet(pkt, total, prof["payload_mode"])
            if p is None:
                ignored += 1
                continue
            key = (p.proto, *sorted((p.src, p.dst)))
            n_done = len(table.done)
            table.add_packet(p)
            flow = table.active.get(key) or (table.done[-1] if len(table.done) > n_done else None)
            if method == "payload" and flow is not None and IP in pkt and pkt[IP].src in attackers:
                s = classify(pkt)
                if s:
                    sigs.setdefault(flow.flow_id, Counter())[s] += 1
    flows = table.finish()
    if method == "csv_join":
        from ddos_sentry.labelling.csv_join import label_flows
        labels, why = label_flows(flows, csv_index)
        return flows, labels, {"packets": total, "ignored_packets": ignored, "flows": len(flows), "dropped": why,
                               "evictions": table.evictions}
    labels, why = [], Counter()
    for f in flows:
        involved = f.source[0] in attackers or f.destination[0] in attackers
        if method == "benign" or not involved:
            labels.append("BENIGN")
            continue
        if method == "capture":
            labels.append(label)
            continue
        c = sigs.get(f.flow_id)
        if not c:
            labels.append(None); why["no attacker payload"] += 1
            continue
        top, n = c.most_common(1)[0]
        cls = SIG2CLASS.get(top)
        if cls is None or n / sum(c.values()) < MIN_SHARE:
            labels.append(None); why[f"unknown signature {top}"] += 1
            continue
        labels.append(cls)
    stats = {"packets": total, "ignored_packets": ignored, "flows": len(flows), "dropped": dict(why),
             "evictions": table.evictions}
    return flows, labels, stats
