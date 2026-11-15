
import pandas as pd
import numpy as np

df = pd.read_csv("training_sample.csv", low_memory=False)

features = [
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

print("Dataset shape:", df.shape)

print("\n=== FEATURE CHECK ===")
for feature in features:
    if feature not in df.columns:
        print("MISSING COLUMN:", feature)
        continue

    values = pd.to_numeric(df[feature], errors="coerce")

    missing = values.isna().sum()
    infinity = np.isinf(values).sum()
    negative = (values < 0).sum()

    print(
        f"{feature}: "
        f"Missing={missing}, "
        f"Infinity={infinity}, "
        f"Negative={negative}"
    )

print("\n=== LABEL COUNTS ===")
print(df["Label"].value_counts())
