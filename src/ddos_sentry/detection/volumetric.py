"""Per-destination packet-rate rule. Catches what the flow model cannot see in time:
  - spoofed floods: every packet has a new source, so every flow has one packet;
  - a flood that never pauses on one 5-tuple (one long flow).
It counts packets before any flow is built, per destination and per second, and alerts when the rate passes BOTH a
fixed floor and a rolling baseline (mean + k * std of that destination's recent quiet seconds), for `sustain_s`
consecutive seconds. Its alerts carry model_version "rule:volumetric@1", so the backend's evidence rule still holds."""
import math
from collections import defaultdict, deque
from dataclasses import dataclass

DETECTOR = "rule:volumetric@1"
REFLECTION_PORTS = {53: "DNS", 123: "NTP", 161: "SNMP", 389: "LDAP", 1900: "SSDP", 137: "NetBIOS", 1434: "MSSQL",
                    69: "TFTP", 111: "Portmap", 11211: "memcached", 19: "CharGEN"}


@dataclass
class VolumetricSettings:
    floor_pps: float = 1000.0     # never alert below this many packets/s to one destination
    k: float = 6.0                # ... and only above mean + k * std of the baseline
    baseline_s: int = 120         # seconds of history in the baseline
    sustain_s: int = 3            # consecutive seconds over the threshold before an alert
    max_sources_tracked: int = 5000


class _Sec:
    __slots__ = ("packets", "bytes", "syn_no_ack", "replies", "tcp", "udp", "srcs", "src_ports")

    def __init__(self):
        self.packets = self.bytes = self.syn_no_ack = self.replies = self.tcp = self.udp = 0
        self.srcs = set()
        self.src_ports = defaultdict(int)


class VolumetricRule:
    def __init__(self, settings=None, allow=None):
        self.s = settings or VolumetricSettings()
        self.allow = allow                     # callable(ip) -> True if allowlisted
        self.cur = defaultdict(_Sec)           # (dst, sec) -> counters of the second being filled
        self.hist = defaultdict(lambda: deque(maxlen=self.s.baseline_s))   # dst -> pps of past normal seconds
        self.run = defaultdict(int)            # dst -> consecutive seconds over the threshold
        self.flood_secs = defaultdict(list)    # (dst, window_start) -> list of seconds that were over threshold

    def add(self, p):
        """p = parsed packet (extractor.Pkt)."""
        dst, src = p.dst[0], p.src[0]
        if self.allow and (self.allow(dst) or self.allow(src)):
            return
        c = self.cur[(dst, int(p.ts))]
        c.packets += 1
        c.bytes += p.length
        if p.proto == 6:
            c.tcp += 1
            if p.flags & 0x02 and not p.flags & 0x10:
                c.syn_no_ack += 1
            elif p.flags & 0x04 or (p.flags & 0x02 and p.flags & 0x10):
                c.replies += 1            # SYN-ACK / RST: a server answering, i.e. backscatter, not an attack on dst
        elif p.proto == 17:
            c.udp += 1
            c.src_ports[p.src[1]] += 1
        if len(c.srcs) < self.s.max_sources_tracked:
            c.srcs.add(src)

    def threshold(self, dst):
        h = self.hist[dst]
        if len(h) < 10:
            return self.s.floor_pps
        m = sum(h) / len(h)
        sd = math.sqrt(sum((x - m) ** 2 for x in h) / (len(h) - 1))
        return max(self.s.floor_pps, m + self.s.k * sd)

    def close_seconds(self, upto):
        """Finish every second < upto. Returns a list of over-threshold seconds as dicts."""
        out = []
        done = sorted(k for k in self.cur if k[1] < upto)
        for key in done:
            dst, sec = key
            c = self.cur.pop(key)
            thr = self.threshold(dst)
            backscatter = c.replies >= 0.8 * c.packets     # the destination is receiving answers, not being flooded
            if c.packets >= thr and not backscatter:
                self.run[dst] += 1
                if self.run[dst] >= self.s.sustain_s:
                    out.append(dict(dst_ip=dst, sec=sec, pps=c.packets, threshold=round(thr, 1), sources=len(c.srcs),
                                    syn_no_ack=c.syn_no_ack, tcp=c.tcp, udp=c.udp, bytes=c.bytes,
                                    top_src_port=max(c.src_ports, key=c.src_ports.get) if c.src_ports else None))
            else:
                self.run[dst] = 0
                self.hist[dst].append(c.packets)     # only normal seconds feed the baseline
        return out


def classify(sec):
    """(attack_type, family, type_mix) of an over-threshold second from its packet mix."""
    n = max(sec["pps"], 1)
    if sec["tcp"] / n >= 0.8 and sec["syn_no_ack"] / n >= 0.8:
        return "SYN flood (rate rule)", "TCP SYN flood", {"SYN without ACK": sec["syn_no_ack"], "other": n - sec["syn_no_ack"]}
    if sec["udp"] / n >= 0.8:
        svc = REFLECTION_PORTS.get(sec.get("top_src_port"))
        if svc:
            return f"{svc} reflection (rate rule)", "UDP reflection", {f"UDP from port {sec['top_src_port']}": sec["udp"]}
        return "UDP flood (rate rule)", "UDP flood", {"UDP": sec["udp"], "other": n - sec["udp"]}
    return "Volumetric flood (rate rule)", "Volumetric", {"TCP": sec["tcp"], "UDP": sec["udp"], "other": n - sec["tcp"] - sec["udp"]}


def severity(pps, floor):
    return "High" if pps >= 10 * floor else "Medium" if pps >= 3 * floor else "Low"


def window_alerts(secs, window_s, floor_pps, shift=0.0):
    """Group over-threshold seconds into one alert per (destination, window)."""
    groups = defaultdict(list)
    for x in secs:
        groups[(x["dst_ip"], int(x["sec"] // window_s * window_s))].append(x)
    alerts = []
    for (dst, w), xs in sorted(groups.items()):
        peak = max(xs, key=lambda x: x["pps"])
        atype, family, mix = classify(peak)
        packets = sum(x["pps"] for x in xs)
        alerts.append({
            "window_start": int(w + shift), "dst_ip": dst, "attack_type": atype, "family": family,
            "type_confidence": 1.0, "severity": severity(peak["pps"], floor_pps),
            "flagged": int(packets), "flows": int(packets), "share": 1.0, "sources": int(max(x["sources"] for x in xs)),
            "packets": int(packets), "type_mix": mix, "model_version": DETECTOR, "detector": "rule",
            "peak_pps": int(peak["pps"]), "threshold_pps": peak["threshold"], "source": "sensor"})
    return alerts
