
import pandas as pd
import numpy as np

FILE = "training_sample.csv"

features = [
    "Flow Bytes/s",
    "Flow Packets/s",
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
    FILE,
    usecols=features + ["Label"],
    low_memory=False
)

print("=== EXTRA FEATURES CHECK ===")

for feature in features:
    values = pd.to_numeric(
        df[feature],
        errors="coerce"
    )

    missing = values.isna().sum()
    infinity = np.isinf(values).sum()
    negative = (values < 0).sum()
    unique = values.nunique()

    print(f"\n{feature}")
    print(f"  Missing: {missing}")
    print(f"  Infinity: {infinity}")
    print(f"  Negative: {negative}")
    print(f"  Unique values: {unique}")

print("\n=== FINISHED ===")
