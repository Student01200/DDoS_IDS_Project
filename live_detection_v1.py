
import argparse
import math
import time
from pathlib import Path

import joblib
import pandas as pd
from scapy.all import AsyncSniffer

from extract_flow_features_v4 import (
    FEATURES,
    FLOW_TIMEOUT,
    get_packet_info,
    new_flow,
    features_for,
    diagnostics_for,
)


MODEL_FILE = "random_forest_20_features.joblib"
FEATURES_OUTPUT = "live_features_v1.csv"
PREDICTIONS_OUTPUT = "live_predictions_v1.csv"


class LiveDetector:
    def __init__(self, model, feature_names):
        self.model = model
        self.feature_names = feature_names

        self.active = {}
        self.completed = []

        self.total_packets = 0
        self.ignored_packets = 0
        self.flow_counter = 0

    def finish_flow(self, key, reason):
        flow = self.active.pop(key)
        flow["end_reason"] = reason
        self.completed.append(flow)

        values = features_for(flow)

        data = pd.DataFrame(
            [values],
            columns=self.feature_names,
        )

        prediction = self.model.predict(data)[0]

        print(
            f"Flow #{flow['flow_id']} | "
            f"Packets: {len(flow['all_lengths'])} | "
            f"Reason: {reason} | "
            f"Prediction: {prediction}",
            flush=True,
        )

    def expire_flows(self, now):
        expired = []

        for key, flow in self.active.items():
            idle = now - flow["last_time"]

            if idle > FLOW_TIMEOUT:
                expired.append(key)

        for key in expired:
            self.finish_flow(key, "TIMEOUT")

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

            if idle > FLOW_TIMEOUT or idle < 0:
                self.finish_flow(key, "TIMEOUT")

        if key not in self.active:
            self.flow_counter += 1

            self.active[key] = new_flow(
                protocol,
                src,
                dst,
                timestamp,
                self.flow_counter,
            )

        flow = self.active[key]

        flow["all_lengths"].append(payload_length)
        flow["all_times"].append(timestamp)
        flow["packet_numbers"].append(
            self.total_packets
        )

        if src == flow["source"]:
            flow["fwd_lengths"].append(payload_length)
            flow["fwd_times"].append(timestamp)
        else:
            flow["bwd_lengths"].append(payload_length)
            flow["bwd_times"].append(timestamp)

        if protocol == 6:
            flags = int(layer.flags)

            if flags & 0x02:
                flow["syn_count"] += 1

            if flags & 0x10:
                flow["ack_count"] += 1

            flow["tcp_flags"].append(str(layer.flags))

        flow["last_time"] = timestamp

        if protocol == 6 and int(layer.flags) & 0x04:
            self.finish_flow(key, "RST")

    def finish_capture(self):
        for key in list(self.active):
            self.finish_flow(key, "END_OF_CAPTURE")

    def save_results(self):
        feature_rows = []
        prediction_rows = []

        for flow in self.completed:
            values = features_for(flow)

            data = pd.DataFrame(
                [values],
                columns=self.feature_names,
            )

            prediction = self.model.predict(data)[0]
            diagnostics = diagnostics_for(flow)

            feature_rows.append(values)

            prediction_rows.append({
                **diagnostics,
                "Prediction": prediction,
            })

        pd.DataFrame(
            feature_rows,
            columns=self.feature_names,
        ).to_csv(FEATURES_OUTPUT, index=False)

        pd.DataFrame(
            prediction_rows
        ).to_csv(PREDICTIONS_OUTPUT, index=False)

        print("\n=== LIVE DETECTION SUMMARY ===")
        print("Packets:", self.total_packets)
        print("Ignored:", self.ignored_packets)
        print("Flows:", len(self.completed))

        if prediction_rows:
            results = pd.DataFrame(prediction_rows)

            print("\n=== PREDICTIONS ===")
            print(
                results["Prediction"]
                .value_counts()
                .to_string()
            )

        print("\nSaved:", FEATURES_OUTPUT)
        print("Saved:", PREDICTIONS_OUTPUT)
        print("DONE")


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--duration",
        type=int,
        default=60,
    )

    args = parser.parse_args()

    if args.duration <= 0:
        raise ValueError(
            "Duration must be greater than zero."
        )

    if not Path(MODEL_FILE).is_file():
        raise FileNotFoundError(MODEL_FILE)

    saved = joblib.load(MODEL_FILE)

    if not isinstance(saved, dict):
        raise ValueError(
            "Expected a dictionary containing "
            "'model' and 'features'."
        )

    model = saved["model"]
    feature_names = list(saved["features"])

    if feature_names != FEATURES:
        raise ValueError(
            "Model features do not match V4 features."
        )

    detector = LiveDetector(
        model,
        feature_names,
    )

    print("\n=== LIVE DDoS DETECTION V1 ===")
    print("Capture duration:", args.duration)
    print("Features:", len(feature_names))

    sniffer = AsyncSniffer(
        filter="ip and (tcp or udp)",
        prn=detector.process_packet,
        store=False,
    )

    started = False

    try:
        sniffer.start()
        started = True

        print("Capturing packets...", flush=True)

        deadline = time.monotonic() + args.duration

        while time.monotonic() < deadline:
            time.sleep(1)
            detector.expire_flows(time.time())

    finally:
        if started:
            sniffer.stop(join=True)

        detector.finish_capture()
        detector.save_results()


if __name__ == "__main__":
    main()
