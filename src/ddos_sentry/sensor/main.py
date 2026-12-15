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

from ddos_sentry import config
from ddos_sentry import detection as core
from ddos_sentry.detection.model_bundle import ModelCardError
from ddos_sentry.detection import volumetric
from ddos_sentry.detection.allowlist import Allowlist
from ddos_sentry.detection.incidents import IncidentTracker
from ddos_sentry.detection.volumetric import VolumetricRule
from ddos_sentry.features import extractor as v5
from ddos_sentry.features import profiles
from ddos_sentry.sensor import heartbeat
from ddos_sentry.sensor.capture import run_live
from ddos_sentry.sensor.config_remote import apply_remote, fetch_settings
from ddos_sentry.sensor.outbox import Outbox

warnings.filterwarnings("ignore")


class Sensor:
    """packets -> flows -> model, plus the per-destination rate rule; alert windows -> incidents.
    tick() returns (alerts, traffic); incident updates are collected with take_incidents()."""

    def __init__(self, detector, settings, model_version=None, quiet_s=20.0, shift=0.0, allowlist=(), volumetric=True,
                 max_flows=200_000, incident_close_s=60):
        self.det, self.s = detector, settings
        self.model_version = model_version or getattr(detector, "version", "unknown")
        self.quiet_s, self.shift = quiet_s, shift
        self.profile = getattr(detector, "profile", None) or profiles.get("cic_v3")[1]
        self.table = v5.FlowTable.from_profile(self.profile, max_flows)
        self.allow = Allowlist(allowlist)
        self.vol = VolumetricRule(allow=self.allow if self.allow else None) if volumetric else None
        self.incidents = IncidentTracker(incident_close_s)
        self._inc_updates = {}
        self.clock = 0.0
        self.pkt_no = 0
        self.pps = Counter()                 # packets per wall second (real counts, not derived from flows)
        self.pending = pd.DataFrame()
        self.emitted_upto = None             # windows with start < emitted_upto are decided
        self.early = set()                   # (dst, window) already alerted before the window was fully decided
        self.vol_secs = []
        self.rule_emitted = set()
        self.monitoring = True
        self.stats = Counter()

    # ---- input -------------------------------------------------------------------------------------
    def feed(self, packet):
        self.pkt_no += 1
        p = v5.parse_packet(packet, self.pkt_no, self.profile["payload_mode"])
        if p is None:
            self.stats["ignored"] += 1
            return
        self.stats["packets"] += 1
        self.clock = max(self.clock, p.ts)
        if self.emitted_upto is None:
            self.emitted_upto = int(p.ts // self.s.window_s * self.s.window_s)
        self.pps[int(p.ts)] += 1
        if self.monitoring:
            if self.vol is not None:
                self.vol.add(p)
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
        self.stats["evictions"] = t.evictions
        if self.vol is not None:
            self.vol_secs += self.vol.close_seconds(float("inf") if final else int(now))
        return self._decide(float("inf") if final else now)

    def take_incidents(self):
        out = list(self._inc_updates.values())
        self._inc_updates = {}
        return out

    def _alert_dict(self, a):
        return {
            "window_start": int(a.window_start + self.shift), "dst_ip": a.dst_ip, "attack_type": a.attack_type,
            "family": a.family, "type_confidence": float(a.type_confidence), "severity": a.severity,
            "flagged": int(a.flagged), "flows": int(a.flows), "share": float(a.share), "sources": int(a.sources),
            "packets": int(a.packets), "type_mix": json.loads(a.type_mix), "model_version": self.model_version,
            "detector": "model", "source": "sensor"}

    def _model_alerts(self, rows, final_windows):
        """rows: scored flows. final_windows: True = these windows are closed; False = only early, complete-enough ones."""
        if not len(rows):
            return []
        if self.allow:
            rows = rows[~rows["dst_ip"].map(self.allow) & ~rows["src_ip"].map(self.allow)]
        _, al = core.windows(rows, self.s)
        out = []
        for a in al.itertuples():
            k = (a.dst_ip, int(a.window_start))
            if k in self.early:
                if final_windows:
                    self.early.discard(k)
                continue
            if not final_windows:
                self.early.add(k)
            out.append(self._alert_dict(a))
        return out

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
        alerts = self._model_alerts(rows, True)
        # early alerts: windows that have ENDED but still wait for slow flows; alert now if the evidence is already there
        if len(self.pending) and now != float("inf"):
            pw = (self.pending["end"] // w * w).astype(int)
            ended = self.pending[(pw + w) <= now]
            alerts += self._model_alerts(ended, False)
        # rate-rule alerts for every finished second
        if self.vol_secs:
            for x in volumetric.window_alerts(self.vol_secs, w, self.vol.s.floor_pps, self.shift):
                k = (x["dst_ip"], x["window_start"])
                if k in self.rule_emitted or (self.allow and self.allow(x["dst_ip"])):
                    continue                     # one rate-rule alert per destination and window (the first seconds)
                self.rule_emitted.add(k)
                alerts.append(x)
            self.vol_secs = []
            if len(self.rule_emitted) > 100_000:
                self.rule_emitted = {k for k in self.rule_emitted if k[1] >= now + self.shift - 3600}
        for al in sorted(alerts, key=lambda x: x["window_start"]):
            inc = self.incidents.add(al, w)
            self._inc_updates[inc["incident_key"]] = IncidentTracker.public(inc)
        for inc in (self.incidents.close_all() if now == float("inf") else self.incidents.close_idle(now + self.shift)):
            self._inc_updates[inc["incident_key"]] = IncidentTracker.public(inc)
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
    from ddos_sentry.detection.model_bundle import version_of
    return version_of(path)


def run_pcap(sensor, pcap, outbox, args):
    from scapy.all import PcapReader
    next_tick = None
    with PcapReader(str(pcap)) as rd:
        for pkt in rd:
            sensor.feed(pkt)
            if next_tick is None:
                next_tick = sensor.clock + 1
            if sensor.clock >= next_tick:
                outbox.add(*sensor.tick(), sensor.take_incidents())
                next_tick = sensor.clock + 1
    outbox.add(*sensor.tick(final=True), sensor.take_incidents())


def main():
    cfg = config.load("sensor", {"model": core.DEFAULT_MODEL, "spool": "sensor_spool.jsonl", "window_s": 10,
                                 "min_flagged": 10, "quiet_s": 20, "allowlist": []})
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--iface")
    src.add_argument("--pcap")
    src.add_argument("--list-ifaces", action="store_true")
    ap.add_argument("--model", default=os.environ.get("DDOS_MODEL", cfg["model"]))
    ap.add_argument("--url", default=os.environ.get("DDOS_BACKEND_URL"), help="e.g. http://localhost/ddos/api")
    ap.add_argument("--ingest-key", default=os.environ.get("DDOS_INGEST_KEY"))
    ap.add_argument("--window", type=int, default=int(cfg["window_s"]))
    ap.add_argument("--min-flagged", type=int, default=int(cfg["min_flagged"]))
    ap.add_argument("--quiet-s", type=float, default=float(cfg["quiet_s"]))
    ap.add_argument("--spool", default=cfg["spool"])
    ap.add_argument("--no-rate-rule", action="store_true", help="switch off the per-destination packet-rate rule")
    ap.add_argument("--shift-to-now", action="store_true", help="pcap mode: move the timestamps so the capture ends now (demo)")
    ap.add_argument("--json-out", help="pcap mode: also write alerts (and incidents) to this JSON file")
    args = ap.parse_args()
    if args.list_ifaces:
        from scapy.all import get_if_list
        print("\n".join(get_if_list()))
        return 0
    if not (args.iface or args.pcap):
        ap.error("give --iface NAME (live) or --pcap FILE (replay); --list-ifaces shows interface names")
    if args.url and not args.ingest_key:
        ap.error("--url needs --ingest-key (or DDOS_INGEST_KEY)")
    try:
        det = core.Detector(args.model, profiles.from_config())
    except (ModelCardError, FileNotFoundError) as e:
        print("ERROR: the model cannot be used:", e, file=sys.stderr)       # fail closed: never run a mismatched model
        return 2
    settings = core.Settings(window_s=args.window, min_flagged=args.min_flagged, quiet_s=args.quiet_s)
    for k in ("high_at", "medium_at", "conf_min"):
        if k in cfg:
            setattr(settings, k, type(getattr(settings, k))(cfg[k]))
    sensor = Sensor(det, settings, det.version, args.quiet_s, allowlist=cfg.get("allowlist") or (),
                    volumetric=not args.no_rate_rule)
    print(f"model {det.version} | extraction profile {det.bundle.profile_name} | rate rule {'on' if sensor.vol else 'off'}")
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
        incs = list(outbox.incidents.values())
        print(f"{Path(args.pcap).name}: packets {sensor.stats['packets']} | flows {sensor.stats['flows']} | "
              f"alerts {len(al)} | incidents {len(incs)} | evictions {sensor.stats['evictions']} | {time.time() - t0:.1f}s")
        for i in incs:
            print(f"  incident {i['dst_ip']:>15} {i['family']:<16} windows {i['windows']:>4} "
                  f"{i['start'] - i['start'] % 1:.0f}-{i['end']:.0f} peak {i['peak_severity']} detectors {i['detectors']}")
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(al), encoding="utf-8")
            Path(args.json_out).with_suffix(".incidents.json").write_text(json.dumps(incs), encoding="utf-8")
        if args.url:
            ok = outbox.send(args.url, args.ingest_key)
            heartbeat.send(args.url, args.ingest_key, heartbeat.payload(sensor, 0, mode="replay"))
            print("sent to backend" if ok else f"backend unreachable - kept in {args.spool} (re-run the sensor to resend)")
        return 0
    return run_live(sensor, args.iface, outbox, args) or 0


if __name__ == "__main__":
    raise SystemExit(main())
