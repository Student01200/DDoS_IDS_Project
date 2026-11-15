
import pandas as pd
import numpy as np

df = pd.read_csv(
    "training_sample.csv",
    low_memory=False
)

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

EXCLUDED = {
    "Label",
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Source Port",
    "Destination Port",
    "Timestamp",
    "Inbound",
    "SimillarHTTP"
}

extra_features = [
    col for col in df.columns
    if col not in EXCLUDED
    and col not in BASE_FEATURES
]

# Clean additional features for comparison
for col in extra_features:
    df[col] = pd.to_numeric(
        df[col],
        errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)

pairs = [
    ("DNS", "LDAP"),
    ("SSDP", "UDP"),
    ("UDPLag", "Syn")
]

for a, b in pairs:
    subset = df[
        df["Label"].isin([a, b])
    ].copy()

    # Keep patterns shared by both labels
    label_counts = subset.groupby(
        BASE_FEATURES,
        dropna=False
    )["Label"].transform("nunique")

    conflicts = subset[label_counts > 1]

    print(f"\n{'=' * 50}")
    print(f"{a} VS {b}")
    print("Conflicting rows:", len(conflicts))

    scores = []

    for feature in extra_features:
        # Fraction of conflicting base-feature groups
        # where this feature takes multiple values
        differing = conflicts.groupby(
            BASE_FEATURES,
            dropna=False
        )[feature].nunique(dropna=False)

        score = (differing > 1).mean()
        scores.append((feature, score))

    scores.sort(
        key=lambda x: x[1],
        reverse=True
    )

    print("\nTOP 10 CANDIDATE FEATURES")

    for feature, score in scores[:10]:
        print(
            f"{feature}: {score:.3f}"
        )
