
import pandas as pd
import numpy as np
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.neighbors import KNeighborsClassifier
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

train_df, val_df = train_test_split(
    df,
    test_size=0.20,
    random_state=42,
    stratify=df["Label"]
)

X_train = train_df[FEATURES].apply(
    pd.to_numeric,
    errors="coerce"
)

y_train = train_df["Label"]

X_val = val_df[FEATURES].apply(
    pd.to_numeric,
    errors="coerce"
)

y_val = val_df["Label"]

X_train = X_train.replace(
    [np.inf, -np.inf], np.nan
)

X_val = X_val.replace(
    [np.inf, -np.inf], np.nan
)

model = Pipeline([
    ("imputer", SimpleImputer(
        strategy="median"
    )),
    ("scaler", StandardScaler()),
    ("knn", KNeighborsClassifier(
        n_neighbors=5,
        weights="distance",
        n_jobs=2
    ))
])

print("Training KNN...", flush=True)
model.fit(X_train, y_train)

print("Evaluating KNN...", flush=True)
predictions = model.predict(X_val)

print("\n=== KNN RESULTS ===")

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
    "knn_model.joblib"
)

print("\nSaved: knn_model.joblib")
