
from pathlib import Path

import joblib
import pandas as pd

MODEL_FILE = Path("random_forest_20_features.joblib")
DATA_FILE = Path("live_flow_features.csv")
OUTPUT_FILE = Path("reports/live_predictions.csv")

# Load saved model
saved = joblib.load(MODEL_FILE)

model = saved["model"]
features = saved["features"]

# Load extracted network-flow features
df = pd.read_csv(DATA_FILE)

missing = [col for col in features if col not in df.columns]
if missing:
    raise ValueError(f"Missing features: {missing}")

X = df[features].copy()

# Check for invalid values
X = X.apply(pd.to_numeric, errors="coerce")

if X.isna().any().any():
    raise ValueError("Missing or invalid feature values found")

import numpy as np

if not np.isfinite(X.to_numpy()).all():
    raise ValueError("Infinite feature values found")

# Predict
predictions = model.predict(X)

results = df.copy()
results["Prediction"] = predictions

# Save results
OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
results.to_csv(OUTPUT_FILE, index=False)

print("\n=== LIVE FLOW PREDICTIONS ===")
print("Flows analyzed:", len(results))
print("\nPredictions by class:")
print(results["Prediction"].value_counts())

print("\nSaved to:", OUTPUT_FILE)
