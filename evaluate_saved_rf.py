
import numpy as np
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# Load the saved model and its feature list
saved = joblib.load("random_forest_20_features.joblib")
model = saved["model"]
features = saved["features"]

# Load the external test sample
df = pd.read_csv("external_test_sample.csv", low_memory=False)

# Exclude the unseen Portmap class
df = df[df["Label"] != "Portmap"].copy()

X = df[features].copy()
y = df["Label"]

# Prepare numeric values
for feature in features:
    X[feature] = pd.to_numeric(X[feature], errors="coerce")

X = X.replace([np.inf, -np.inf], np.nan)

# Check for invalid values
missing = int(X.isna().sum().sum())
print("Missing or invalid values:", missing)

if missing > 0:
    raise ValueError(
        "Test data contains missing or invalid values. "
        "Do not replace them without matching training preprocessing."
    )

# Predict using the saved model
predictions = model.predict(X)

print("\n=== SAVED MODEL: MULTICLASS RESULTS ===")
print("Accuracy:", round(accuracy_score(y, predictions), 4))

print(classification_report(
    y,
    predictions,
    zero_division=0
))

# Binary attack detection
y_binary = (y != "BENIGN").astype(int)
pred_binary = (predictions != "BENIGN").astype(int)

print("\n=== SAVED MODEL: BINARY DDOS DETECTION ===")

print(
    "Precision:",
    round(precision_score(y_binary, pred_binary), 4)
)
print(
    "Recall:",
    round(recall_score(y_binary, pred_binary), 4)
)
print(
    "F1:",
    round(f1_score(y_binary, pred_binary), 4)
)

print("\nBinary confusion matrix:")
print(confusion_matrix(
    y_binary,
    pred_binary,
    labels=[0, 1]
))

# Find attacks incorrectly classified as BENIGN
missed_mask = (y != "BENIGN") & (predictions == "BENIGN")

missed_attacks = y[missed_mask]

print("\n=== MISSED ATTACKS BY TYPE ===")

print("Total missed attacks:", len(missed_attacks))

print("\nMissed attacks by actual type:")
print(missed_attacks.value_counts().to_string())

print("\n=== MISSED ATTACK RATE BY TYPE ===")

for attack in sorted(y.unique()):
    if attack == "BENIGN":
        continue

    total = (y == attack).sum()
    missed = (missed_attacks == attack).sum()

    print(
        f"{attack}: {missed} / {total} "
        f"({missed / total * 100:.2f}%)"
    )

# Analyze UDP and UDPLag
print("\n=== UDP AND UDPLAG ANALYSIS ===")

for attack in ["UDP", "UDPLag"]:
    mask = y == attack

    print(f"\nActual attack: {attack}")
    print("Total samples:", int(mask.sum()))

    if mask.sum() > 0:
        print(
            pd.Series(predictions[mask.to_numpy()])
            .value_counts()
            .to_string()
        )

# Analyze SYN attacks missed by the model

syn_missed = X[
    (y == "Syn") & (predictions == "BENIGN")
]

syn_detected = X[
    (y == "Syn") & (predictions == "Syn")
]

benign = X[y == "BENIGN"]

check_features = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "SYN Flag Count",
    "ACK Flag Count",
    "Packet Length Mean",
    "Flow IAT Mean",
    "Fwd Packets/s"
]

print("\n=== SYN FEATURE COMPARISON ===")

print("Missed SYN:", len(syn_missed))
print("Correctly classified SYN:", len(syn_detected))
print("Real BENIGN:", len(benign))

comparison = pd.DataFrame({
    "Missed SYN": syn_missed[check_features].median(),
    "Detected SYN": syn_detected[check_features].median(),
    "Real BENIGN": benign[check_features].median()
})

print("\nMEDIAN FEATURE VALUES:")
print(comparison.round(2).to_string())

print("\n=== SYN BACKWARD PACKETS DISTRIBUTION ===")

for name, group in [
    ("Missed SYN", syn_missed),
    ("Detected SYN", syn_detected),
    ("Real BENIGN", benign)
]:
    print(f"\n{name}:")
    print(
        group["Total Backward Packets"]
        .value_counts()
        .head(10)
        .to_string()
    )
# Detailed multiclass confusion matrix
labels = list(model.classes_)

cm = pd.DataFrame(
    confusion_matrix(
        y,
        predictions,
        labels=labels
    ),
    index=labels,
    columns=labels
)

print("\n=== SAVED MODEL CONFUSION MATRIX ===")
print(cm.to_string())

cm.to_csv("reports/saved_rf_confusion_matrix.csv")

# Most common classification mistakes
errors = pd.DataFrame({
    "Actual": y.to_numpy(),
    "Predicted": predictions
})

errors = errors[
    errors["Actual"] != errors["Predicted"]
]

print("\n=== MOST COMMON CLASSIFICATION ERRORS ===")

print(
    errors.groupby(["Actual", "Predicted"])
    .size()
    .sort_values(ascending=False)
    .head(20)
    .to_string()
)

print("\nTotal classification errors:", len(errors))
print("\n=== FINISHED ===")
