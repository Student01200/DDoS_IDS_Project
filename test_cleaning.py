
import csv
import math

file_path = r"C:\Users\GoldenTech\Desktop\DDoS_IDS_Project\DrDoS_LDAP.csv"

def clean_value(value):
    value = value.strip()

    if value.lower() in ("", "nan", "null", "none"):
        return None

    try:
        number = float(value)

        if not math.isfinite(number):
            return None

        return number

    except ValueError:
        return None

checked = 0
found = 0

with open(file_path, "r", encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)
    reader.fieldnames = [name.strip() for name in reader.fieldnames]

    for row in reader:
        checked += 1

        original = row["Flow Packets/s"]
        cleaned = clean_value(original)

        if cleaned is None:
            found += 1

            if found <= 5:
                print("Original:", original)
                print("Cleaned:", cleaned)
                print("Label:", row["Label"])
                print("-" * 30)

        if found == 5:
            break

print("Records checked:", checked)
print("Invalid values found:", found)
