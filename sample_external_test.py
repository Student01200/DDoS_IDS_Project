
import csv
import io
import random
import zipfile
from collections import Counter

import pandas as pd

ZIP_PATH = r"D:\CSV-03-11.zip"
OUTPUT = "external_test_sample.csv"

SAMPLE_SIZE = 2000
SEED = 42

# Labels already used by our training models
KNOWN_LABELS = {
    "BENIGN", "DNS", "LDAP", "MSSQL",
    "NTP", "NetBIOS", "SNMP", "SSDP",
    "Syn", "TFTP", "UDP", "UDPLag",
    "WebDDoS"
}

LABEL_MAP = {
    "UDP-lag": "UDPLag",
    "DrDoS_LDAP": "LDAP",
    "DrDoS_MSSQL": "MSSQL",
    "DrDoS_NetBIOS": "NetBIOS",
    "DrDoS_UDP": "UDP"
}

rng = random.Random(SEED)

samples = {}
counts = Counter()
fieldnames = None

with zipfile.ZipFile(ZIP_PATH) as z:
    csv_files = [
        name for name in z.namelist()
        if name.lower().endswith(".csv")
    ]

    for filename in csv_files:
        print(f"Reading: {filename}", flush=True)

        with z.open(filename) as raw:
            with io.TextIOWrapper(
                raw,
                encoding="utf-8-sig",
                errors="replace",
                newline=""
            ) as file:
                reader = csv.DictReader(file)

                # Remove extra spaces from column names
                reader.fieldnames = [
                    name.strip().lstrip("\ufeff")
                    for name in reader.fieldnames
                ]

                if fieldnames is None:
                    fieldnames = reader.fieldnames

                for row in reader:
                    label = row["Label"].strip()
                    label = LABEL_MAP.get(label, label)

                    # Keep Portmap separately for unseen-attack analysis
                    if label not in KNOWN_LABELS and label != "Portmap":
                        continue

                    row["Label"] = label

                    counts[label] += 1
                    n = counts[label]

                    bucket = samples.setdefault(label, [])

                    if len(bucket) < SAMPLE_SIZE:
                        bucket.append(row)
                    else:
                        j = rng.randrange(n)
                        if j < SAMPLE_SIZE:
                            bucket[j] = row

rows = [
    row
    for bucket in samples.values()
    for row in bucket
]

rng.shuffle(rows)

pd.DataFrame(
    rows,
    columns=fieldnames
).to_csv(OUTPUT, index=False)

print("\n=== EXTERNAL TEST SAMPLE ===")

for label in sorted(samples):
    print(
        f"{label}: {len(samples[label])} "
        f"sampled from {counts[label]}"
    )

print(f"\nTotal sampled rows: {len(rows)}")
print(f"Saved to: {OUTPUT}")
