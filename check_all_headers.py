
import csv
from pathlib import Path

folder_path = Path(input("CSV folder path: ").strip().strip('"'))

csv_files = sorted(folder_path.rglob("*.csv"))

print("CSV files found:", len(csv_files))

reference_columns = None

for file_path in csv_files:
    with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.reader(file)
        columns = [column.strip() for column in next(reader)]

    if reference_columns is None:
        reference_columns = columns
        status = "REFERENCE"
    elif columns == reference_columns:
        status = "MATCH"
    else:
        status = "DIFFERENT"

    print(file_path.name, "|", len(columns), "columns |", status)


import zipfile
import io

zip_path = input("\nEnter CSV-03-11 ZIP path: ").strip().strip('"')

with zipfile.ZipFile(zip_path, "r") as archive:
    for name in sorted(archive.namelist()):
        if not name.lower().endswith(".csv"):
            continue

        with archive.open(name) as raw_file:
            text_file = io.TextIOWrapper(
                raw_file, encoding="utf-8-sig", newline=""
            )
            reader = csv.reader(text_file)
            columns = [col.strip() for col in next(reader)]

        if columns == reference_columns:
            status = "MATCH"
        else:
            status = "DIFFERENT"

        print(name, "|", len(columns), "columns |", status)
