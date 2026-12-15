"""How many packets per second one sensor process can handle. Feeds a capture as fast as possible through the
sensor (parse -> rate rule -> flow table -> model -> windows) and reports the processing rate. The drop rate at an
input rate r is then max(0, 1 - capacity / r) for a sustained flood (the capture queue only absorbs short bursts)."""
import time

from scapy.all import PcapReader

from ddos_sentry import detection as core
from ddos_sentry.sensor.main import Sensor


def measure(detector, pcap, max_packets=200_000):
    pkts = []
    with PcapReader(str(pcap)) as rd:
        for p in rd:
            pkts.append(p)
            if len(pkts) >= max_packets:
                break
    s = Sensor(detector, core.Settings(), detector.version)
    t0 = time.perf_counter()
    nxt = None
    for p in pkts:
        s.feed(p)
        if nxt is None:
            nxt = s.clock + 1
        if s.clock >= nxt:
            s.tick()
            nxt = s.clock + 1
    s.tick(final=True)
    dt = time.perf_counter() - t0
    cap = len(pkts) / dt
    rates = [1000, 2000, 5000, 10000, 50000]
    return {"capture": str(pcap), "packets": len(pkts), "seconds": round(dt, 2), "capacity_pps": round(cap),
            "drop_rate_at": {r: round(max(0.0, 1 - cap / r), 3) for r in rates}}
