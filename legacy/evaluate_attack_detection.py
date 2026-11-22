
import pandas as pd
import numpy as np
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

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
    "Bwd IAT Mean"
]

print("Loading model...", flush=True)

# This is the original saved 20-feature RF model.
# It is not necessarily identical to the depth-25
# model used in our previous external evaluation.
saved = joblib.load("random_forest_20_features.joblib")

model = saved["model"]
features = saved["features"]

print("Loading external test...", flush=True)

df = pd.read_csv(
    "external_test_sample.csv",
    low_memory=False
)

# Portmap is an unseen attack class.
# Exclude it from known-class metrics.
df = df[df["Label"] != "Portmap"].copy()

X = df[features].apply(
    pd.to_numeric,
    errors="coerce"
)

X = X.replace(
    [np.inf, -np.inf], np.nan
)

# This saved RF model was trained on clean features.
# Check before prediction rather than silently
# changing preprocessing.
if X.isna().any().any():
    raise ValueError(
        "Missing/invalid values found in test features."
    )

y_true = df["Label"]

print("Predicting...", flush=True)

y_pred = model.predict(X)

# Convert labels to attack / benign for evaluation
true_binary = (y_true != "BENIGN").astype(int)
pred_binary = (pd.Series(y_pred) != "BENIGN").astype(int)

print("\n=== ATTACK DETECTION RESULTS ===")

print(
    "Accuracy:",
    round(accuracy_score(true_binary, pred_binary), 4)
)

print(
    "Precision:",
    round(precision_score(true_binary, pred_binary), 4)
)

print(
    "Recall:",
    round(recall_score(true_binary, pred_binary), 4)
)

print(
    "F1:",
    round(f1_score(true_binary, pred_binary), 4)
)

tn, fp, fn, tp = confusion_matrix(
    true_binary,
    pred_binary,
    labels=[0, 1]
).ravel()

print("\n=== CONFUSION MATRIX ===")
print("TP - Correctly detected attacks:", tp)
print("TN - Correctly detected benign:", tn)
print("FP - False alarms:", fp)
print("FN - Missed attacks:", fn)

print("\n=== ATTACK TYPE CLASSIFICATION ===")
print(
    "Multiclass accuracy:",
    round(accuracy_score(y_true, y_pred), 4)
)

print("\n=== FINISHED ===")
