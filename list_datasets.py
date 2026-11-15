
import zipfile

zip_path = input("Enter ZIP file path: ").strip().strip('"')

with zipfile.ZipFile(zip_path, "r") as archive:
    print("\nFiles inside ZIP:\n")

    for item in archive.infolist():
        if item.filename.lower().endswith(".csv"):
            print(item.filename)
            print("Size:", round(item.file_size / (1024**2), 2), "MB")
            print("-" * 30)
