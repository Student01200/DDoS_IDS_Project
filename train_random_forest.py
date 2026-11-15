
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib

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
    "Protocol"
]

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

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=15,
    min_samples_leaf=5,
    random_state=42,
    n_jobs=2
)

print("Training Random Forest...", flush=True)
model.fit(X_train, y_train)

predictions = model.predict(X_val)

print("\n=== RANDOM FOREST RESULTS ===")
print(classification_report(
    y_val,
    predictions,
    zero_division=0
))

joblib.dump(
    {"model": model, "features": FEATURES},
    "random_forest_model.joblib"
)

print("\nRandom Forest model saved!")
