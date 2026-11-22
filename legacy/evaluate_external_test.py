
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    classification_report,
    confusion_matrix
)

BASE_FEATURES = [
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

HEADER = "Fwd Header Length"

train_df = pd.read_csv(
    "training_sample.csv",
    low_memory=False
)

test_df = pd.read_csv(
    "external_test_sample.csv",
    low_memory=False
)

# Portmap was not present in training
unknown = test_df[test_df["Label"] == "Portmap"]

known_test = test_df[
    test_df["Label"] != "Portmap"
].copy()

y_train = train_df["Label"]
y_test = known_test["Label"]

print("Known test rows:", len(known_test))
print("Unseen Portmap rows:", len(unknown))

for name, features in [
    ("20 FEATURES", BASE_FEATURES),
    ("21 FEATURES", BASE_FEATURES + [HEADER])
]:
    print(f"\n=== {name} ===", flush=True)

    X_train = train_df[features].copy()
    X_test = known_test[features].copy()

    # Convert columns to numeric
    for feature in features:
        X_train[feature] = pd.to_numeric(
            X_train[feature], errors="coerce"
        )
        X_test[feature] = pd.to_numeric(
            X_test[feature], errors="coerce"
        )

    # Treat negative header lengths as invalid
    if HEADER in features:
        X_train.loc[
            X_train[HEADER] < 0, HEADER
        ] = np.nan

        X_test.loc[
            X_test[HEADER] < 0, HEADER
        ] = np.nan

    X_train = X_train.replace(
        [np.inf, -np.inf], np.nan
    )
    X_test = X_test.replace(
        [np.inf, -np.inf], np.nan
    )

    model = Pipeline([
        ("imputer", SimpleImputer(
            strategy="median"
        )),
        ("forest", RandomForestClassifier(
            n_estimators=100,
            max_depth=25,
            min_samples_leaf=3,
            random_state=42,
            n_jobs=2
        ))
    ])

    print("Training...", flush=True)
    model.fit(X_train, y_train)

    print("Evaluating...", flush=True)
    predictions = model.predict(X_test)

    from sklearn.metrics import precision_score, recall_score

    # Convert attack labels to binary labels
    y_binary = (y_test != "BENIGN").astype(int)
    pred_binary = (predictions != "BENIGN").astype(int)

    print("\n=== BINARY DDOS DETECTION ===")

    print(
        "Binary Precision:",
        round(precision_score(y_binary, pred_binary), 4)
    )

    print(
        "Binary Recall:",
        round(recall_score(y_binary, pred_binary), 4)
    )

    print(
        "Binary F1:",
        round(f1_score(y_binary, pred_binary), 4)
    )

    print("\nBinary confusion matrix:")
    print(
        confusion_matrix(
            y_binary,
            pred_binary,
            labels=[0, 1]
        )
    )


    print(
        "Accuracy:",
        round(
            accuracy_score(y_test, predictions), 4
        )
    )

    print(
        "Macro F1:",
        round(
            f1_score(
                y_test,
                predictions,
                average="macro",
                labels = sorted(
                set(y_test.unique()) | set(predictions)
                ),
                zero_division=0
            ),
            4
        )
    )

    print("\nCLASSIFICATION REPORT")
    print(classification_report(
        y_test,
        predictions,
        labels=sorted(y_test.unique()),
        zero_division=0
    ))

    labels = sorted(y_test.unique())

    cm = pd.DataFrame(
        confusion_matrix(
            y_test,
            predictions,
            labels=labels
        ),
        index=labels,
        columns=labels
    )

    print("\nCONFUSION MATRIX")
    print(cm.to_string())

    print("\n=== UDP AND UDPLAG ERROR ANALYSIS ===")

    for attack in ["UDP", "UDPLag"]:
        mask = y_test == attack

        actual_count = int(mask.sum())

        if actual_count == 0:
            print(f"\n{attack}: No samples in test set")
            continue

        attack_predictions = pd.Series(
            predictions[mask.to_numpy()]
        )

        correct = int(
            (attack_predictions == attack).sum()
        )

        missed_as_benign = int(
            (attack_predictions == "BENIGN").sum()
        )

        confused_with_attacks = (
            actual_count - correct - missed_as_benign
        )

        print(f"\nActual attack: {attack}")
        print("Total samples:", actual_count)
        print("Correctly classified:", correct)
        print("Predicted as BENIGN:", missed_as_benign)
        print("Predicted as other attacks:", confused_with_attacks)

        print("\nPrediction distribution:")
        print(
            attack_predictions.value_counts().to_string()
        )

        print(
            "Recall:",
            round(correct / actual_count * 100, 2),
            "%"
        )

    # Analyze Portmap separately
    X_unknown = unknown[features].copy()

    for feature in features:
        X_unknown[feature] = pd.to_numeric(
            X_unknown[feature],
            errors="coerce"
        )

    if HEADER in features:
        X_unknown.loc[
            X_unknown[HEADER] < 0, HEADER
        ] = np.nan

    X_unknown = X_unknown.replace(
        [np.inf, -np.inf], np.nan
    )

    unknown_predictions = model.predict(X_unknown)

    print("\nPORTMAP PREDICTED AS")
    print(
        pd.Series(unknown_predictions)
        .value_counts()
        .head(5)
        .to_string()
    )

print("\n=== FINISHED ===")
