
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

STEPS = [
    ("Capture", "capture_to_pcap.py"),
    ("Extract", "extract_flow_features_v2.py"),
    ("Predict", "predict_live_flows.py"),
    ("Alerts", "generate_alerts.py"),
]

cycle = 0

print("IDS continuous monitoring started.")
print("Press Ctrl+C to stop.")

try:
    while True:
        cycle += 1

        print(f"\n{'=' * 50}")
        print(f"MONITORING CYCLE: {cycle}")
        print(f"Started at: {datetime.now()}")
        print(f"{'=' * 50}")

        for title, script in STEPS:
            print(f"\n=== {title} ===", flush=True)

            subprocess.run(
                [sys.executable, str(BASE_DIR / script)],
                cwd=BASE_DIR,
                check=True,
            )

        print(f"\nCycle {cycle} completed successfully.")

        time.sleep(2)

except KeyboardInterrupt:
    print("\nMonitoring stopped by user.")

except subprocess.CalledProcessError as error:
    print(f"\nPipeline failed with exit code: {error.returncode}")
    sys.exit(1)
