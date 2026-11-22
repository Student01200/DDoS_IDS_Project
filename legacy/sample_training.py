
import csv
import random
from pathlib import Path
from collections import defaultdict

SOURCE = Path(r"D:\CSV-01-12\01-12")
OUTPUT = Path("training_sample.csv")

random.seed(42)

LABEL_MAP = {
    "BENIGN": "BENIGN",
    "DrDoS_DNS": "DNS",
    "DrDoS_LDAP": "LDAP",
    "DrDoS_MSSQL": "MSSQL",
    "DrDoS_NetBIOS": "NetBIOS",
    "DrDoS_NTP": "NTP",
    "DrDoS_SNMP": "SNMP",
    "DrDoS_SSDP": "SSDP",
    "DrDoS_UDP": "UDP",
    "Syn": "Syn",
    "TFTP": "TFTP",
    "UDP-lag": "UDPLag",
    "WebDDoS": "WebDDoS"
}

ATTACK_LIMIT = 10_000
BENIGN_LIMIT = 30_000

samples = defaultdict(list)
seen = defaultdict(int)

files = sorted(SOURCE.glob("*.csv"))

if len(files) != 11:
    raise RuntimeError(
        f"Expected 11 CSV files, found {len(files)}"
    )

for path in files:
    print(f"Reading: {path.name}", flush=True)

    with open(
        path, "r", encoding="utf-8-sig", newline=""
    ) as file:

        reader = csv.DictReader(file)
        reader.fieldnames = [
            name.strip() for name in reader.fieldnames
        ]

        for row in reader:
            original = (row.get("Label") or "").strip()

            if original not in LABEL_MAP:
                raise ValueError(
                    f"Unknown label: {original!r}"
                )

            label = LABEL_MAP[original]
            seen[label] += 1

            limit = (
                BENIGN_LIMIT
                if label == "BENIGN"
                else ATTACK_LIMIT
            )

            row["Label"] = label
            bucket = samples[label]

            if len(bucket) < limit:
                bucket.append(row)
            else:
                index = random.randrange(seen[label])

                if index < limit:
                    bucket[index] = row

print("\nWriting output...", flush=True)

all_rows = [
    row
    for bucket in samples.values()
    for row in bucket
]

random.shuffle(all_rows)

fieldnames = list(all_rows[0].keys())

with open(
    OUTPUT, "w", encoding="utf-8",
    newline=""
) as file:

    writer = csv.DictWriter(
        file, fieldnames=fieldnames
    )

    writer.writeheader()
    writer.writerows(all_rows)

print("\n=== SAMPLE SUMMARY ===")

for label in sorted(samples):
    print(
        f"{label}: "
        f"{len(samples[label]):,} selected "
        f"from {seen[label]:,}"
    )

print(f"\nTotal selected: {len(all_rows):,}")
print(f"Saved to: {OUTPUT.resolve()}")
