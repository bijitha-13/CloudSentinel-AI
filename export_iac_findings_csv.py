
import csv
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT_FILE = BASE_DIR / "reports" / "iac_security_assessment_report.json"
OUTPUT_FILE = BASE_DIR / "reports" / "iac_security_findings.csv"

with REPORT_FILE.open("r", encoding="utf-8-sig") as file:
    report = json.load(file)

columns = [
    "source",
    "check_id",
    "title",
    "resource",
    "severity",
    "status",
    "recommendation",
]

with OUTPUT_FILE.open(
    "w",
    newline="",
    encoding="utf-8-sig"
) as file:
    writer = csv.DictWriter(file, fieldnames=columns)
    writer.writeheader()

    for finding in report.get("findings", []):
        writer.writerow({
            column: finding.get(column, "")
            for column in columns
        })

print("========== IaC CSV EXPORT ==========")
print(f"Findings exported: {report.get('finding_count', 0)}")
print(f"CSV file: {OUTPUT_FILE}")
print(f"File exists: {OUTPUT_FILE.exists()}")
