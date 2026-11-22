
from pathlib import Path

import joblib
import pandas as pd

MODEL_FILE = Path("random_forest_20_features.joblib")
DATA_FILE = Path("live_flow_features_v3.csv")

FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow IAT Mean",
    "Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "Protocol",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Std",
    "Flow IAT Std",
    "Flow IAT Max",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
]


def main():
    def main():
        if not MODEL_FILE.is_file():
           print(f"ERROR: Model file not found: {MODEL_FILE}")
        return

    if not DATA_FILE.is_file():
        print(f"ERROR: Data file not found: {DATA_FILE}")
        return

    model = joblib.load(MODEL_FILE)
    saved_features = model["features"]
    model = model["model"]
    print("=== MODEL FILE CONTENTS ===")
    print("Loaded object type:", type(model))

    if isinstance(model, dict):
        print("Dictionary keys:", list(model.keys()))
        for key, value in model.items():
            print(f"{key}: {type(value)}")

    data = pd.read_csv(DATA_FILE)

    missing = [name for name in FEATURES if name not in data.columns]

    if missing:
        print("ERROR: Missing features:")
        for name in missing:
            print(f" - {name}")
        return

    X = data[FEATURES].copy()

    if X.empty:
        print("ERROR: No flows available for prediction.")
        return

    print("=== LIVE FLOW MODEL TEST ===")
    print(f"Flows: {len(X)}")
    print(f"Features: {len(X.columns)}")
    if list(saved_features) != list(X.columns):
       print("ERROR: Feature order does not match training.")
       print("Training features:", saved_features)
       print("Current features:", list(X.columns))
       return
    predictions = model.predict(X)
    probabilities = model.predict_proba(X)

    print("\n=== PREDICTION PROBABILITIES ===")

    for i, probs in enumerate(probabilities):
        print(f"\nFlow {i + 1}:")
        print(f"Predicted: {predictions[i]}")

        ranked = sorted(
        zip(model.classes_, probs),
        key=lambda item: item[1],
        reverse=True
        )

    for label, probability in ranked[:5]:
        print(f"  {label}: {probability * 100:.2f}%")
    print("\n=== PREDICTIONS ===")

    for index, prediction in enumerate(predictions, start=1):
        print(f"Flow {index}: {prediction}")

    results = data.copy()
    results["Prediction"] = predictions
    results.to_csv("live_predictions.csv", index=False)

    print("\nSaved: live_predictions.csv")
    print("DONE")


if __name__ == "__main__":
    main()
