"""ddos_sentry.sensor - DDoS Sentry sensor: packets -> V5 flows -> saved model -> window alerts -> PHP backend (api/ingest.php).

  Live capture (needs Npcap on Windows, run as administrator):
      python -m ddos_sentry.sensor --iface "Wi-Fi" --url http://localhost/ddos/api --ingest-key KEY --model models/rf_v3/model.joblib
  Replay a pcap through exactly the same code (clock = packet time) - used for tests and demos:
      python -m ddos_sentry.sensor --pcap slice_Syn.pcap --model models/rf_v3/model.joblib [--url ... --ingest-key ... --shift-to-now]
  List interfaces:  python -m ddos_sentry.sensor --list-ifaces

Design rules (ROADMAP): the model file is only loaded, never changed; an alert is sent only with its evidence
(flagged flows, type mix, confidence) and the model version; if the backend is unreachable alerts are kept in a spool
file and re-sent, never dropped silently; the admin's thresholds come from the web settings page.
A flow is scored once it has been quiet for --quiet-s seconds (default 20). A window is closed (alerts decided) only
after every flow that ended inside it has been scored, so alerts appear about window + quiet seconds after the attack starts."""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
import warnings
from collections import Counter
from pathlib import Path

import pandas as pd

from ddos_sentry import detection as core
from ddos_sentry.features import extractor as v5
from ddos_sentry.sensor.capture import run_live
from ddos_sentry.sensor.config_remote import apply_remote, fetch_settings
from ddos_sentry.sensor.outbox import Outbox

warnings.filterwarnings("ignore")


class Sensor:
    def __init__(self, detector, settings, model_version, quiet_s=20.0, shift=0.0):
        self.det, self.s, self.model_version = detector, settings, model_version
        self.quiet_s, self.shift = quiet_s, shift
        self.table = v5.FlowTable(core.PROFILE["fin_mode"], core.PROFILE["rst_mode"], core.PROFILE["timeout_mode"], core.PROFILE["timeout"])
        self.clock = 0.0
        self.pkt_no = 0
        self.pps = Counter()                 # packets per wall second (real counts, not derived from flows)
        self.pending = pd.DataFrame()
        self.emitted_upto = None             # windows with start < emitted_upto are decided
        self.monitoring = True
        self.stats = Counter()

    # ---- input -------------------------------------------------------------------------------------
    def feed(self, packet):
        self.pkt_no += 1
        p = v5.parse_packet(packet, self.pkt_no, core.PROFILE["payload_mode"])
        if p is None:
            self.stats["ignored"] += 1
            return
        self.stats["packets"] += 1
        self.clock = max(self.clock, p.ts)
        if self.emitted_upto is None:
            self.emitted_upto = int(p.ts // self.s.window_s * self.s.window_s)
        self.pps[int(p.ts)] += 1
        if self.monitoring:
            self.table.add_packet(p)

    # ---- periodic work -----------------------------------------------------------------------------
    def tick(self, now=None, final=False):
        """Score quiet flows, then decide every window that can no longer change. Returns (alerts, traffic) dicts."""
        now = self.clock if now is None else now
        self.clock = max(self.clock, now)
        t = self.table
        if final:
            t.finish()
        else:
            cut = now - self.quiet_s
            for key in [k for k, f in t.active.items() if f.last <= cut]:
                t._close(key, "QUIET")
            t.expire(now)
        done, t.done = t.done, []
        if done:
            self.pending = pd.concat([self.pending, self.det.score(done)], ignore_index=True)
            self.stats["flows"] += len(done)
        return self._decide(float("inf") if final else now)

    def _decide(self, now):
        if self.emitted_upto is None:
            return [], []
        w = self.s.window_s
        limit = float("inf") if now == float("inf") else int((now - self.quiet_s - 1) // w * w)   # windows starting before this are closed
        pend = self.pending
        if len(pend):
            win = (pend["end"] // w * w).astype(int)
            closed = win < limit
            rows, self.pending = pend[closed], pend[~closed].reset_index(drop=True)
        else:
            rows = pend
        alerts = []
        if len(rows):
            _, al = core.windows(rows, self.s)
            for a in al.itertuples():
                alerts.append({
                    "window_start": int(a.window_start + self.shift), "dst_ip": a.dst_ip, "attack_type": a.attack_type,
                    "family": a.family, "type_confidence": float(a.type_confidence), "severity": a.severity,
                    "flagged": int(a.flagged), "flows": int(a.flows), "share": float(a.share), "sources": int(a.sources),
                    "packets": int(a.packets), "type_mix": json.loads(a.type_mix), "model_version": self.model_version,
                    "source": "sensor"})
        sec_limit = limit if limit != float("inf") else float("inf")
        by_sec = {}
        if len(rows):
            g = rows.assign(sec=rows["end"].astype(int)).groupby("sec").agg(flows=("flow_id", "size"), flagged=("flagged", "sum"))
            by_sec = {int(k): (int(r.flows), int(r.flagged)) for k, r in g.iterrows()}
        traffic = []
        for sec in sorted(s for s in list(self.pps) if s < sec_limit):
            fl, fg = by_sec.pop(sec, (0, 0))
            traffic.append({"ts": int(sec + self.shift), "pps": float(self.pps.pop(sec)), "flows": fl, "flagged": fg})
        for sec, (fl, fg) in by_sec.items():      # flows ending in a second where no packet was counted (rounding): keep them
            traffic.append({"ts": int(sec + self.shift), "pps": 0.0, "flows": fl, "flagged": fg})
        if limit != float("inf"):
            self.emitted_upto = limit
        self.stats["alerts"] += len(alerts)
        return alerts, traffic


def model_version_of(path):
    h = hashlib.sha256(Path(path).read_bytes()).hexdigest()[:12]
    p = Path(path)
    name = p.parent.name if p.name == "model.joblib" else p.name     # models/rf_v3/model.joblib -> rf_v3
    return f"{name}@{h}"


def run_pcap(sensor, pcap, outbox, args):
    from scapy.all import PcapReader
    next_tick = None
    with PcapReader(str(pcap)) as rd:
        for pkt in rd:
            sensor.feed(pkt)
            if next_tick is None:
                next_tick = sensor.clock + 1
            if sensor.clock >= next_tick:
                outbox.add(*sensor.tick())
                next_tick = sensor.clock + 1
    outbox.add(*sensor.tick(final=True))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface")
    src.add_argument("--pcap")
    src.add_argument("--list-ifaces", action="store_true")
    ap.add_argument("--model", default=os.environ.get("DDOS_MODEL", core.DEFAULT_MODEL))
    ap.add_argument("--url", default=os.environ.get("DDOS_BACKEND_URL"), help="e.g. http://localhost/ddos/api")
    ap.add_argument("--ingest-key", default=os.environ.get("DDOS_INGEST_KEY"))
    ap.add_argument("--window", type=int, default=10)
    ap.add_argument("--min-flagged", type=int, default=10)
    ap.add_argument("--quiet-s", type=float, default=20.0)
    ap.add_argument("--spool", default="sensor_spool.jsonl")
    ap.add_argument("--shift-to-now", action="store_true", help="pcap mode: move the timestamps so the capture ends now (demo)")
    ap.add_argument("--json-out", help="pcap mode: also write alerts to this JSON file")
    args = ap.parse_args()
    if args.list_ifaces:
        from scapy.all import get_if_list
        print("\n".join(get_if_list()))
        return 0
    if not (args.iface or args.pcap):
        ap.error("give --iface NAME (live) or --pcap FILE (replay); --list-ifaces shows interface names")
    if args.url and not args.ingest_key:
        ap.error("--url needs --ingest-key (or DDOS_INGEST_KEY)")
    det = core.Detector(args.model)
    sensor = Sensor(det, core.Settings(window_s=args.window, min_flagged=args.min_flagged), model_version_of(args.model), args.quiet_s)
    if args.url:
        try:
            apply_remote(sensor, fetch_settings(args.url, args.ingest_key))
            print("settings from the web interface:", sensor.s.to_json(), "| monitoring", "ON" if sensor.monitoring else "OFF")
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            print("WARNING: could not read settings from the backend, using defaults:", getattr(e, "reason", e), file=sys.stderr)
    outbox = Outbox(args.spool if args.url else None)
    t0 = time.time()
    if args.pcap:
        if args.shift_to_now:
            from scapy.all import PcapReader
            last = 0.0
            with PcapReader(args.pcap) as rd:
                for pkt in rd:
                    last = float(pkt.time)
            sensor.shift = time.time() - last
        run_pcap(sensor, args.pcap, outbox, args)
        al = outbox.alerts
        print(f"{Path(args.pcap).name}: packets {sensor.stats['packets']} | flows {sensor.stats['flows']} | alerts {len(al)} | {time.time() - t0:.1f}s")
        for a in sorted(al, key=lambda x: -x["flagged"])[:8]:
            print(f"  {a['dst_ip']:>15} {a['attack_type']:<28} flagged {a['flagged']:>6}/{a['flows']:<6} conf {a['type_confidence']:.2f} {a['severity']}")
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(al), encoding="utf-8")
        if args.url:
            ok = outbox.send(args.url, args.ingest_key)
            print("sent to backend" if ok else f"backend unreachable - kept in {args.spool} (re-run the sensor to resend)")
        return 0
    return run_live(sensor, args.iface, outbox, args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
