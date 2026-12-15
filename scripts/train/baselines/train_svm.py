
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.svm import SVC
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    classification_report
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

print("Loading data...", flush=True)

df = pd.read_csv(
    "training_sample.csv",
    usecols=FEATURES + ["Label"],
    low_memory=False
)

# Use the same validation split as previous models
train_df, val_df = train_test_split(
    df,
    test_size=0.20,
    random_state=42,
    stratify=df["Label"]
)

# Select up to 2000 training rows per class
sampled_parts = []

for label, group in train_df.groupby("Label"):
    n = min(2000, len(group))

    sampled_parts.append(
        group.sample(n=n, random_state=42)
    )

svm_train = pd.concat(
    sampled_parts,
    ignore_index=True
)

X_train = svm_train[FEATURES].apply(
    pd.to_numeric, errors="coerce"
)

y_train = svm_train["Label"]

X_val = val_df[FEATURES].apply(
    pd.to_numeric, errors="coerce"
)

y_val = val_df["Label"]

X_train = X_train.replace(
    [np.inf, -np.inf], np.nan
)

X_val = X_val.replace(
    [np.inf, -np.inf], np.nan
)

print("Training rows:", len(X_train))
print("Validation rows:", len(X_val))

model = Pipeline([
    ("imputer", SimpleImputer(
        strategy="median"
    )),
    ("scaler", StandardScaler()),
    ("svm", SVC(
        kernel="rbf",
        C=1.0,
        gamma="scale",
        cache_size=500
    ))
])

print("Training SVM...", flush=True)

model.fit(X_train, y_train)

print("Evaluating...", flush=True)

predictions = model.predict(X_val)

print("\n=== SVM RESULTS ===")

print(
    "Accuracy:",
    round(
        accuracy_score(y_val, predictions),
        4
    )
)

print(
    "Macro F1:",
    round(
        f1_score(
            y_val,
            predictions,
            average="macro",
            zero_division=0
        ),
        4
    )
)

print("\nCLASSIFICATION REPORT")

print(
    classification_report(
        y_val,
        predictions,
        zero_division=0
    )
)

joblib.dump(
    {
        "model": model,
        "features": FEATURES
    },
    "svm_model.joblib"
)

print("\nSaved: svm_model.joblib")
