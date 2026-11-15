
import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import confusion_matrix

# Load the saved model
saved = joblib.load("random_forest_20_features.joblib")

model = saved["model"]
features = saved["features"]

# Load external test data
df = pd.read_csv(
    "external_test_sample.csv",
    low_memory=False
)

# Portmap was not included in training
df = df[df["Label"] != "Portmap"].copy()

X = df[features].apply(
    pd.to_numeric,
    errors="coerce"
)

X = X.replace(
    [np.inf, -np.inf], np.nan
)

if X.isna().any().any():
    raise ValueError(
        "Invalid values found in test features."
    )

y_true = df["Label"]
y_pred = model.predict(X)

# Include all actual AND predicted labels
labels = sorted(
    set(y_true.unique()) | set(y_pred)
)

cm = confusion_matrix(
    y_true,
    y_pred,
    labels=labels
)

cm_df = pd.DataFrame(
    cm,
    index=labels,
    columns=labels
)

print("\n=== FULL CONFUSION MATRIX ===")
print(cm_df.to_string())

print("\n=== TOP CLASSIFICATION ERRORS ===")

for label in sorted(y_true.unique()):
    mask = y_true.to_numpy() == label

    wrong = pd.Series(
        y_pred[mask]
    )

    wrong = wrong[wrong != label]

    print(f"\nActual class: {label}")
    print(f"Total errors: {len(wrong)}")

    if len(wrong) > 0:
        print(
            wrong.value_counts()
            .head(5)
            .to_string()
        )

cm_df.to_csv("full_confusion_matrix.csv")

print("\nSaved: full_confusion_matrix.csv")
print("\n=== FINISHED ===")
