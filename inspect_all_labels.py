
import csv
import io
import zipfile
from pathlib import Path
from collections import Counter

folder = Path(r"D:\CSV-01-12\01-12")
zip_path = Path(r"D:\CSV-03-11.zip")

def count_labels(reader):
    counts = Counter()

    for row in reader:
        label = row.get("Label", "").strip()
        counts[label] += 1

    return counts

def inspect_file(name, file):
    reader = csv.DictReader(file)
    reader.fieldnames = [
        column.strip() for column in reader.fieldnames
    ]

    counts = count_labels(reader)

    print(f"\n{name}", flush=True)
    print("Total:", sum(counts.values()), flush=True)
    print("Labels:", dict(counts), flush=True)

print("=== TRAINING DATA ===", flush=True)

for path in sorted(folder.glob("*.csv")):
    with open(path, "r", encoding="utf-8-sig", newline="") as file:
        inspect_file(path.name, file)

print("\n=== TEST DATA ===", flush=True)

with zipfile.ZipFile(zip_path, "r") as archive:
    for name in sorted(archive.namelist()):
        if not name.lower().endswith(".csv"):
            continue

        with archive.open(name) as raw:
            with io.TextIOWrapper(
                raw, encoding="utf-8-sig", newline=""
            ) as file:
                inspect_file(name, file)

print("\nFinished!", flush=True)
