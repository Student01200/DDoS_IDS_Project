
import argparse
import csv
import math
import queue
import time
from datetime import datetime
from pathlib import Path

import joblib
import pandas as pd
from scapy.all import AsyncSniffer

from extract_flow_features_v4 import (
    FEATURES,
    get_packet_info,
    new_flow,
    features_for,
    diagnostics_for,
)


MODEL_FILE = "random_forest_20_features.joblib"
OUTPUT_FILE = "live_predictions_v2.csv"

CSV_COLUMNS = [
    "Detection Time",
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Packet Count",
    "Flow Duration",
    "End Reason",
    "Prediction Status",
    "Prediction",
]


class LiveDetector:
    def __init__(
        self,
        model,
        feature_names,
        idle_timeout,
        snapshot_interval,
    ):
        self.model = model
        self.feature_names = feature_names
        self.idle_timeout = idle_timeout
        self.snapshot_interval = snapshot_interval

        self.active = {}
        self.flow_counter = 0

        self.total_packets = 0
        self.ignored_packets = 0
        self.total_predictions = 0
        self.final_flows = 0

        self.packet_queue = queue.Queue()

        self.output = open(
            OUTPUT_FILE,
            "w",
            newline="",
            encoding="utf-8",
            buffering=1,
        )

        self.writer = csv.DictWriter(
            self.output,
            fieldnames=CSV_COLUMNS,
        )
        self.writer.writeheader()

    def enqueue_packet(self, packet):
        self.packet_queue.put(packet)

    def predict_flow(self, flow, status, reason):
        values = features_for(flow)

        data = pd.DataFrame(
            [values],
            columns=self.feature_names,
        )

        data = data.replace(
            [float("inf"), float("-inf")],
            float("nan"),
        ).fillna(0)

        prediction = str(
            self.model.predict(data)[0]
        )

        diagnostics = diagnostics_for(flow)

        row = {
            "Detection Time":
                datetime.now().isoformat(
                    timespec="seconds"
                ),
            "Flow ID": flow["flow_id"],
            "Source IP": diagnostics["Source IP"],
            "Source Port": diagnostics["Source Port"],
            "Destination IP":
                diagnostics["Destination IP"],
            "Destination Port":
                diagnostics["Destination Port"],
            "Protocol": flow["protocol"],
            "Packet Count":
                len(flow["all_lengths"]),
            "Flow Duration":
                values["Flow Duration"],
            "End Reason": reason,
            "Prediction Status": status,
            "Prediction": prediction,
        }

        self.writer.writerow(row)
        self.output.flush()

        self.total_predictions += 1

        if status == "FINAL":
            self.final_flows += 1

        print(
            f"Flow #{flow['flow_id']} | "
            f"Packets: {row['Packet Count']} | "
            f"Status: {status} | "
            f"Reason: {reason} | "
            f"Prediction: {prediction}",
            flush=True,
        )

    def finish_flow(self, key, reason):
        flow = self.active.pop(key)
        flow["end_reason"] = reason

        self.predict_flow(
            flow,
            "FINAL",
            reason,
        )

    def process_packet(self, packet):
        self.total_packets += 1

        info = get_packet_info(packet)

        if info is None:
            self.ignored_packets += 1
            return

        (
            protocol,
            src,
            dst,
            payload_length,
            timestamp,
            layer,
        ) = info

        key = (protocol, *sorted((src, dst)))

        if key in self.active:
            previous = self.active[key]
            idle = timestamp - previous["last_time"]

            if idle > self.idle_timeout or idle < 0:
                self.finish_flow(key, "IDLE_TIMEOUT")

        if key not in self.active:
            self.flow_counter += 1

            flow = new_flow(
                protocol,
                src,
                dst,
                timestamp,
                self.flow_counter,
            )

            flow["last_snapshot"] = timestamp

            self.active[key] = flow

        flow = self.active[key]

        flow["all_lengths"].append(payload_length)
        flow["all_times"].append(timestamp)
        flow["packet_numbers"].append(
            self.total_packets
        )

        if src == flow["source"]:
            flow["fwd_lengths"].append(
                payload_length
            )
            flow["fwd_times"].append(timestamp)
        else:
            flow["bwd_lengths"].append(
                payload_length
            )
            flow["bwd_times"].append(timestamp)

        if protocol == 6:
            flags = int(layer.flags)

            if flags & 0x02:
                flow["syn_count"] += 1

            if flags & 0x10:
                flow["ack_count"] += 1

            flow["tcp_flags"].append(
                str(layer.flags)
            )

        flow["last_time"] = timestamp

        if protocol == 6 and int(layer.flags) & 0x04:
            self.finish_flow(key, "RST")

    def check_flows(self, now):
        for key in list(self.active):
            flow = self.active.get(key)

            if flow is None:
                continue

            idle = now - flow["last_time"]

            if idle >= self.idle_timeout:
                self.finish_flow(
                    key,
                    "IDLE_TIMEOUT",
                )
                continue

            since_snapshot = (
                now - flow["last_snapshot"]
            )

            if since_snapshot >= self.snapshot_interval:
                self.predict_flow(
                    flow,
                    "PRELIMINARY",
                    "PERIODIC_SNAPSHOT",
                )

                flow["last_snapshot"] = now

    def finish_remaining(self):
        for key in list(self.active):
            self.finish_flow(
                key,
                "CAPTURE_STOPPED",
            )

    def close(self):
        self.output.close()

    def print_summary(self):
        print("\n=== LIVE DETECTION V2 SUMMARY ===")
        print("Packets:", self.total_packets)
        print("Ignored:", self.ignored_packets)
        print("Final flows:", self.final_flows)
        print(
            "Prediction events:",
            self.total_predictions,
        )
        print("Saved:", OUTPUT_FILE)
        print("DONE")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--duration",
        type=int,
        default=120,
        help="Capture seconds; 0 means continuous",
    )

    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=15.0,
    )

    parser.add_argument(
        "--snapshot-interval",
        type=float,
        default=10.0,
    )

    args = parser.parse_args()

    if (
        args.duration < 0
        or args.idle_timeout <= 0
        or args.snapshot_interval <= 0
    ):
        parser.error("Invalid timing parameters")

    if not Path(MODEL_FILE).is_file():
        raise FileNotFoundError(MODEL_FILE)

    saved = joblib.load(MODEL_FILE)

    model = saved["model"]
    feature_names = list(saved["features"])

    if feature_names != FEATURES:
        raise ValueError(
            "Model features do not match V4."
        )

    detector = LiveDetector(
        model,
        feature_names,
        args.idle_timeout,
        args.snapshot_interval,
    )

    sniffer = AsyncSniffer(
        filter="ip and (tcp or udp)",
        prn=detector.enqueue_packet,
        store=False,
    )

    print("\n=== LIVE DDoS DETECTION V2 ===")
    print("Duration:", args.duration)
    print("Idle timeout:", args.idle_timeout)
    print(
        "Snapshot interval:",
        args.snapshot_interval,
    )

    started = False
    start_time = time.monotonic()

    try:
        sniffer.start()
        started = True

        print(
            "Live detection started. "
            "Press Ctrl+C to stop.",
            flush=True,
        )

        while True:
            elapsed = (
                time.monotonic() - start_time
            )

            if (
                args.duration > 0
                and elapsed >= args.duration
            ):
                break

            try:
                packet = detector.packet_queue.get(
                    timeout=0.5
                )
                detector.process_packet(packet)

            except queue.Empty:
                pass

            detector.check_flows(time.time())

    except KeyboardInterrupt:
        print("\nStopping capture...")

    finally:
        try:
            if started:
                sniffer.stop(join=True)
        finally:
            while True:
                try:
                    packet = (
                        detector.packet_queue.get_nowait()
                    )
                except queue.Empty:
                    break

                detector.process_packet(packet)

            detector.finish_remaining()
            detector.close()
            detector.print_summary()


if __name__ == "__main__":
    main()
