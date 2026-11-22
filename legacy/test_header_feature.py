
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, f1_score, recall_score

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

df = pd.read_csv(
    "training_sample.csv",
    usecols=BASE_FEATURES + [HEADER, "Label"]
)

# Preserve exactly the same training/validation rows
train_idx, val_idx = train_test_split(
    np.arange(len(df)),
    test_size=0.20,
    random_state=42,
    stratify=df["Label"]
)

y_train = df.iloc[train_idx]["Label"]
y_val = df.iloc[val_idx]["Label"]

for name, features in [
    ("20 FEATURES", BASE_FEATURES),
    ("21 FEATURES", BASE_FEATURES + [HEADER])
]:
    X = df[features].copy()

    if HEADER in features:
        X.loc[X[HEADER] < 0, HEADER] = np.nan

    X = X.replace([np.inf, -np.inf], np.nan)

    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("forest", RandomForestClassifier(
            n_estimators=100,
            max_depth=25,
            min_samples_leaf=3,
            random_state=42,
            n_jobs=2
        ))
    ])

    model.fit(X.iloc[train_idx], y_train)
    pred = model.predict(X.iloc[val_idx])

    print(f"\n=== {name} ===")
    print(
        "Accuracy:",
        round(accuracy_score(y_val, pred), 4)
    )
    print(
        "Macro F1:",
        round(f1_score(
            y_val, pred, average="macro"
        ), 4)
    )

    recalls = recall_score(
        y_val,
        pred,
        labels=["DNS", "LDAP", "SSDP", "UDP", "UDPLag", "Syn"],
        average=None,
        zero_division=0
    )

    for attack, value in zip(
        ["DNS", "LDAP", "SSDP", "UDP", "UDPLag", "Syn"],
        recalls
    ):
        print(f"{attack} Recall: {value:.4f}")
