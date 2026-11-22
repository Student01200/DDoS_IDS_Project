
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib

FEATURES = [
    # Original 10 features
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

    # Additional 10 features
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

print("Training Random Forest with 20 features...",
      flush=True)

model.fit(X_train, y_train)

predictions = model.predict(X_val)

print("\n=== RF 20 FEATURES RESULTS ===")
print(classification_report(
    y_val,
    predictions,
    zero_division=0
))

joblib.dump(
    {
        "model": model,
        "features": FEATURES
    },
    "random_forest_20_features.joblib"
)

print("\nModel saved successfully!")

from sklearn.metrics import confusion_matrix

labels = model.classes_

cm = confusion_matrix(
    y_val,
    predictions,
    labels=labels
)

cm_df = pd.DataFrame(
    cm,
    index=labels,
    columns=labels
)

print("\n=== TOP CONFUSIONS ===")

for actual_class in ["DNS", "SSDP", "UDPLag", "UDP", "LDAP"]:
    row = cm_df.loc[actual_class].copy()

    # Exclude correct predictions
    row[actual_class] = 0

    print(f"\nActual class: {actual_class}")

    for predicted_class, count in row.nlargest(3).items():
        print(f"  Predicted as {predicted_class}: {count}")
