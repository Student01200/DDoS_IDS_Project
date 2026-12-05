"""usage: python cut_csv_from_zip.py "D:\\CSV-03-11.zip" Syn OUT.csv --start "2018-11-03 11:29:30" --end "2018-11-03 11:29:36"
Streams the CSV member(s) whose name contains MEMBER_SUBSTR (e.g. Syn) and keeps only rows whose
Timestamp (CSV local time) falls in [start, end). Nothing is extracted to disk except OUT.csv.
CSV time = PCAP UTC - 3h. For slice_Syn.pcap (UTC 14:29:30..14:29:35) use start 11:29:30, end 11:29:36."""
import argparse
import csv
import io
import sys
import zipfile

ap = argparse.ArgumentParser()
ap.add_argument("zip")
ap.add_argument("member", help="substring of the CSV file name inside the zip, e.g. Syn")
ap.add_argument("out")
ap.add_argument("--start", required=True)
ap.add_argument("--end", required=True)
a = ap.parse_args()

kept = scanned = 0
with zipfile.ZipFile(a.zip) as z:
    names = [n for n in z.namelist() if n.lower().endswith(".csv") and a.member.lower() in n.lower()]
    if not names:
        sys.exit("no CSV member matches; members: " + ", ".join(n for n in z.namelist() if n.lower().endswith('.csv')))
    print("members:", names)
    with open(a.out, "w", newline="", encoding="utf-8") as out:
        writer = None
        for name in names:
            with z.open(name) as raw, io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="") as fh:
                reader = csv.reader(fh)
                header = [h.strip() for h in next(reader)]
                ti = header.index("Timestamp")
                if writer is None:
                    writer = csv.writer(out)
                    writer.writerow(header)
                for row in reader:
                    scanned += 1
                    if len(row) <= ti:
                        continue
                    if a.start <= row[ti].strip() < a.end:
                        writer.writerow(row)
                        kept += 1
print(f"scanned {scanned} rows, kept {kept} -> {a.out}")
