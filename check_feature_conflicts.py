
import pandas as pd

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

df = pd.read_csv(
    "training_sample.csv",
    usecols=FEATURES + ["Label"]
)

pairs = [
    ("DNS", "LDAP"),
    ("SSDP", "UDP"),
    ("UDPLag", "Syn")
]

for class_a, class_b in pairs:
    subset = df[
        df["Label"].isin([class_a, class_b])
    ].copy()

    # Group records with identical feature values
    grouped = subset.groupby(
        FEATURES,
        dropna=False
    )["Label"].nunique()

    conflicting_patterns = grouped[grouped > 1]

    if len(conflicting_patterns) > 0:
        conflicting_rows = subset.merge(
            conflicting_patterns.reset_index()[FEATURES],
            on=FEATURES,
            how="inner"
        )

        print(f"\n{class_a} VS {class_b}")
        print(
            "Conflicting feature patterns:",
            len(conflicting_patterns)
        )
        print(
            "Rows involved:",
            len(conflicting_rows)
        )
    else:
        print(f"\n{class_a} VS {class_b}")
        print("No exact conflicts found.")
