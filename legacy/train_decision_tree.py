
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib

DATA_PATH = Path("training_sample.csv")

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
    DATA_PATH,
    usecols=FEATURES + ["Label"]
)

X = df[FEATURES]
y = df["Label"]

X_train, X_val, y_train, y_val = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

model = DecisionTreeClassifier(
    max_depth=15,
    min_samples_leaf=5,
    random_state=42
)

print("Training model...", flush=True)
model.fit(X_train, y_train)

predictions = model.predict(X_val)

print("\n=== VALIDATION RESULTS ===")
print(classification_report(
    y_val,
    predictions,
    zero_division=0
))

print("\n=== CONFUSION MATRIX ===")
print(confusion_matrix(
    y_val,
    predictions,
    labels=model.classes_
))

print("\nClass order:")
print(list(model.classes_))

joblib.dump(
    {"model": model, "features": FEATURES},
    "decision_tree_model.joblib"
)

print("\nModel saved successfully!")
