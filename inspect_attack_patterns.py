
import pandas as pd

FEATURES = [
    "Packet Length Mean",
    "Fwd Packet Length Mean",
    "ACK Flag Count",
    "Total Length of Fwd Packets",
    "Bwd Packets/s",
    "Protocol"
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

for attack_a, attack_b in PAIRS:
    print(f"\n{'=' * 50}")
    print(f"{attack_a} VS {attack_b}")
    print(f"{'=' * 50}")

    for feature in FEATURES:
        print(f"\nFeature: {feature}")

        for attack in [attack_a, attack_b]:
            values = df.loc[
                df["Label"] == attack,
                feature
            ]

            print(f"\n  {attack}")
            print(
                f"  Unique values: {values.nunique()}"
            )
            print(
                "  Top 3 values:"
            )
            print(
                values.value_counts().head(3).to_string()
            )
