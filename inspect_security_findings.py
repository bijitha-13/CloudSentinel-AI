import csv
from pathlib import Path

path = Path("reports/security_findings.csv")

with path.open("r", encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)

    print("COLUMNS:")
    print(reader.fieldnames)

    rows = list(reader)

    print("\nTOTAL FINDINGS:", len(rows))

    print("\nFIRST TWO FINDINGS:")
    for row in rows[:2]:
        for key, value in row.items():
            print(f"{key}: {value}")
        print("-" * 60)
