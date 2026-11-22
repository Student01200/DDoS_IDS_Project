
import pandas as pd

FEATURES = [
    "Fwd Header Length",
    "Fwd Header Length.1",
    "min_seg_size_forward"
]

PAIRS = [
    ("DNS", "LDAP"),
    ("SSDP", "UDP"),
    ("UDPLag", "Syn")
]

df = pd.read_csv(
    "training_sample.csv",
    usecols=FEATURES + ["Label"]
)

for a, b in PAIRS:
    print(f"\n{'=' * 45}")
    print(f"{a} VS {b}")
    print(f"{'=' * 45}")

    for feature in FEATURES:
        print(f"\nFeature: {feature}")

        for attack in [a, b]:
            values = df.loc[
                df["Label"] == attack,
                feature
            ]

            print(f"\n{attack}")
            print(
                "Unique values:",
                values.nunique()
            )
            print("Top 5 values:")
            print(
                values.value_counts()
                .head(5)
                .to_string()
            )

print("\n=== DUPLICATE COLUMN CHECK ===")

same = df[
    "Fwd Header Length"
].equals(
    df["Fwd Header Length.1"]
)

print(
    "Are header length columns identical?",
    same
)
