
import csv

file_path = r"C:\Users\GoldenTech\Desktop\DDoS_IDS_Project\DrDoS_LDAP.csv"
import os

print("File exists:", os.path.isfile(file_path))

with open(file_path, mode="r", encoding="utf-8-sig", newline="") as file:
    reader = csv.reader(file)

    columns = next(reader)

    print("Number of columns:", len(columns))
    print("Column names:")

    for index, column in enumerate(columns, start=1):
        print(index, column.strip())

    print("\nFirst 5 records:")

    for index, row in enumerate(reader):
        if index == 5:
            break

        print("Record", index + 1)
        print("Values:", len(row))
        print("Label:", row[-1])
        print("-" * 30)

from collections import Counter

label_counts = Counter()
total_records = 0
invalid_rows = 0

with open(file_path, mode="r", encoding="utf-8-sig", newline="") as file:
    reader = csv.reader(file)
    columns = next(reader)
    expected_columns = len(columns)

    for row in reader:
        if len(row) != expected_columns:
            invalid_rows += 1
            continue

        total_records += 1
        label_counts[row[-1].strip()] += 1

print("\nTotal valid records:", total_records)
print("Invalid rows:", invalid_rows)
print("\nLabel distribution:")

for label, count in label_counts.items():
    print(label, ":", count)

import math
from collections import Counter

missing_counts = Counter()
infinity_counts = Counter()
invalid_number_counts = Counter()

numeric_columns = [
    col.strip()
    for col in columns
    if col.strip() not in [
        "Flow ID", "Source IP", "Destination IP",
        "Timestamp", "SimillarHTTP", "Label"
    ]
]


with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
    print("\nStarting data quality check...", flush=True)

    reader = csv.DictReader(file, skipinitialspace=True)

    for row_number, row in enumerate(reader, start=1):

        if row_number % 100000 == 0:
            print(f"Checked {row_number:,} records...", flush=True)

        for column in numeric_columns:
            value = row[column].strip()

            if value == "" or value.lower() in ("nan", "null", "none"):
                missing_counts[column] += 1
                continue

            try:
                number = float(value)

                if math.isinf(number):
                    infinity_counts[column] += 1

            except ValueError:
                invalid_number_counts[column] += 1

print("\nMissing values:")
print(dict(missing_counts))

print("\nInfinity values:")
print(dict(infinity_counts))

print("\nInvalid numeric values:")
print(dict(invalid_number_counts))

import csv
import math
from collections import Counter

file_path = r"C:\Users\GoldenTech\Desktop\DDoS_IDS_Project\DrDoS_LDAP.csv"

affected_labels = Counter()
affected_records = 0
zero_duration_records = 0

def is_bad(value):
    value = value.strip()

    if value == "":
        return True

    try:
        return not math.isfinite(float(value))
    except ValueError:
        return True

with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file, skipinitialspace=True)

    for row in reader:
        bad_bytes = is_bad(row["Flow Bytes/s"])
        bad_packets = is_bad(row["Flow Packets/s"])

        if bad_bytes or bad_packets:
            affected_records += 1
            affected_labels[row["Label"].strip()] += 1

            if float(row["Flow Duration"]) == 0:
                zero_duration_records += 1

print("\nAffected records:", affected_records)
print("Affected labels:", dict(affected_labels))
print("Zero duration among affected:", zero_duration_records)
