
import pandas as pd
import numpy as np

df = pd.read_csv(
    "training_sample.csv",
    low_memory=False
)

excluded = {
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

features = [
    col for col in df.columns
    if col not in excluded
]

# Convert remaining columns to numeric values
X = df[features].apply(
    pd.to_numeric,
    errors="coerce"
)

# Normalize infinity and missing values
X = X.replace(
    [np.inf, -np.inf],
    np.nan
)

data = X.copy()
data["Label"] = df["Label"]

pairs = [
    ("DNS", "LDAP"),
    ("SSDP", "UDP"),
    ("UDPLag", "Syn")
]

print("Features checked:", len(features))

for a, b in pairs:
    subset = data[
        data["Label"].isin([a, b])
    ]

    grouped = subset.groupby(
        features,
        dropna=False
    )["Label"].nunique()

    conflicts = grouped[grouped > 1]

    if len(conflicts) == 0:
        rows = 0
    else:
        conflict_keys = (
            conflicts.index.to_frame(index=False)
        )

        rows = len(
            subset.merge(
                conflict_keys,
                on=features,
                how="inner"
            )
        )

    print(f"\n{a} VS {b}")
    print("Conflicting patterns:", len(conflicts))
    print("Rows involved:", rows)
