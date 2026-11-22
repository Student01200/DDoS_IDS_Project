
from pathlib import Path
from datetime import datetime
import pandas as pd

PREDICTIONS_FILE = Path("reports/live_predictions.csv")
ALERTS_FILE = Path("reports/alerts.csv")

df = pd.read_csv(PREDICTIONS_FILE)

if "Prediction" not in df.columns:
    raise ValueError("Prediction column is missing")

alerts = df[df["Prediction"] != "BENIGN"].copy()

alerts.insert(
    0,
    "Detection Time",
    datetime.now().isoformat(timespec="seconds")
)

alerts["Alert Status"] = "UNVERIFIED"

ALERTS_FILE.parent.mkdir(parents=True, exist_ok=True)

if not alerts.empty:
    alerts.to_csv(
        ALERTS_FILE,
        mode="a",
        header=not ALERTS_FILE.exists()
               or ALERTS_FILE.stat().st_size == 0,
        index=False
    )

print("\n=== ALERT GENERATION RESULTS ===")
print("Flows analyzed:", len(df))
print("Potential alerts:", len(alerts))
print("Alert status: UNVERIFIED")

if alerts.empty:
    print("No new alerts to save.")
else:
    print("Alerts saved to:", ALERTS_FILE)
