"""Live capture loop (Scapy AsyncSniffer; Npcap on Windows)."""
import queue
import sys
import time
import urllib.error

from ddos_sentry.sensor import heartbeat
from ddos_sentry.sensor.config_remote import apply_remote, fetch_settings


def run_live(sensor, iface, outbox, args):
    from scapy.all import AsyncSniffer
    q = queue.Queue(maxsize=500000)
    dropped = [0]

    def enqueue(pkt):
        try:
            q.put_nowait(pkt)
        except queue.Full:
            dropped[0] += 1           # reported below; the sensor says so instead of pretending it saw everything
    sn, errors = None, []
    for flt in ("ip and (tcp or udp)", None):      # a capture filter needs libpcap/Npcap; without it we filter in Python
        cand = AsyncSniffer(iface=iface or None, filter=flt, prn=enqueue, store=False)
        cand.start()
        time.sleep(1.5)
        if cand.running and cand.thread is not None and cand.thread.is_alive():
            sn = cand
            break
        try:
            cand.stop()
        except Exception as e:     # scapy re-raises the error that killed the capture thread
            errors.append(str(e))
    if sn is None:
        print("ERROR: capture could not start:", " | ".join(errors) or "unknown error",
              "\nOn Windows install Npcap (https://npcap.com) and run the terminal as Administrator.", file=sys.stderr)
        return 2
    print("sensor running on", iface or "default interface", "- Ctrl+C to stop", flush=True)
    last_tick = last_cfg = last_send = last_beat = 0.0
    try:
        while True:
            try:
                sensor.feed(q.get(timeout=0.2))
                while True:
                    sensor.feed(q.get_nowait())
            except queue.Empty:
                pass
            now = time.time()
            if not (sn.running and sn.thread.is_alive()):
                print("ERROR: the capture stopped unexpectedly (network adapter removed or permissions lost).", file=sys.stderr)
                return 2
            if now - last_tick >= 1:
                last_tick = now
                outbox.add(*sensor.tick(now), sensor.take_incidents())
            if args.url and now - last_cfg >= 30:
                last_cfg = now
                try:
                    apply_remote(sensor, fetch_settings(args.url, args.ingest_key))
                except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
                    print("could not read settings, keeping the current ones:", getattr(e, "reason", e), file=sys.stderr)
            if args.url and now - last_beat >= heartbeat.INTERVAL_S:
                last_beat = now
                heartbeat.send(args.url, args.ingest_key, heartbeat.payload(sensor, dropped[0]))
            if args.url and now - last_send >= 3 and (outbox.alerts or outbox.traffic or outbox.incidents):
                last_send = now
                outbox.send(args.url, args.ingest_key)
            if int(now) % 30 == 0 and now - getattr(run_live, "_p", 0) > 5:
                run_live._p = now
                print(time.strftime("%H:%M:%S"), dict(sensor.stats), "dropped", dropped[0], "pending(alerts,traffic)", outbox.pending(),
                      "open incidents", len(sensor.incidents.open), flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            sn.stop()
        except Exception:
            pass
        outbox.add(*sensor.tick(final=True), sensor.take_incidents())
        if args.url:
            outbox.send(args.url, args.ingest_key)
        print("stopped. dropped packets:", dropped[0], "| unsent (alerts,traffic):", outbox.pending())
