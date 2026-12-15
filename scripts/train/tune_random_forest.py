
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    recall_score
)

from ddos_sentry.schema import FEATURES

df = pd.read_csv(
    "training_sample.csv",
    usecols=FEATURES + ["Label"]
)

X = df[FEATURES]
y = df["Label"]

X_train, X_val, y_train, y_val = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

experiments = [
    {"max_depth": 15, "min_samples_leaf": 5},
    {"max_depth": 25, "min_samples_leaf": 3},
    {"max_depth": None, "min_samples_leaf": 1}
]

for settings in experiments:
    print(f"\nTesting: {settings}", flush=True)

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=settings["max_depth"],
        min_samples_leaf=settings["min_samples_leaf"],
        random_state=42,
        n_jobs=2
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_val)

    print(
        "Accuracy:",
        round(accuracy_score(y_val, predictions), 4)
    )

    print(
        "Macro F1:",
        round(
            f1_score(
                y_val,
                predictions,
                average="macro"
            ),
            4
        )
    )

    recalls = recall_score(
        y_val,
        predictions,
        labels=["DNS", "SSDP", "UDPLag"],
        average=None,
        zero_division=0
    )

    for attack, recall in zip(
        ["DNS", "SSDP", "UDPLag"],
        recalls
    ):
        print(
            f"{attack} Recall:",
            round(recall, 4)
        )
