
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.inspection import permutation_importance
from sklearn.metrics import f1_score

saved = joblib.load(
    "random_forest_20_features.joblib"
)

model = saved["model"]
features = saved["features"]

df = pd.read_csv(
    "training_sample.csv",
    usecols=features + ["Label"]
)

X = df[features]
y = df["Label"]

_, X_val, _, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Smaller stratified sample for faster inspection
_, X_check, _, y_check = train_test_split(
    X_val,
    y_val,
    test_size=0.25,
    random_state=42,
    stratify=y_val
)

baseline = f1_score(
    y_check,
    model.predict(X_check),
    average="macro"
)

print(f"Baseline Macro F1: {baseline:.4f}")
print("Calculating feature importance...", flush=True)

result = permutation_importance(
    model,
    X_check,
    y_check,
    scoring="f1_macro",
    n_repeats=2,
    random_state=42,
    n_jobs=1
)

importance = pd.DataFrame({
    "Feature": features,
    "Importance": result.importances_mean
})

importance = importance.sort_values(
    "Importance",
    ascending=False
)

print("\n=== FEATURE IMPORTANCE ===")
print(importance.to_string(index=False))
