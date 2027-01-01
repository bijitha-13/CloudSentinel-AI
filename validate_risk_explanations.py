import csv
import json
from pathlib import Path
from collections import Counter

csv_path = Path("reports/security_findings.csv")
json_path = Path("reports/security_finding_explanations_report.json")

with csv_path.open("r", encoding="utf-8-sig", newline="") as file:
    original = list(csv.DictReader(file))

with json_path.open("r", encoding="utf-8") as file:
    report = json.load(file)

generated = report["findings"]

print("=" * 65)
print("CLOUDSENTINEL EXPLANATION REPORT VALIDATION")
print("=" * 65)

checks = {}

checks["Source finding count is 19"] = len(original) == 19
checks["Generated finding count is 19"] = len(generated) == 19
checks["Report total matches generated records"] = (
    report["total_findings"] == len(generated)
)

original_keys = Counter(
    (f["rule_id"], f["resource"], f["evidence"])
    for f in original
)

generated_keys = Counter(
    (
        f["finding"]["rule_id"],
        f["finding"]["resource"],
        f["finding"]["evidence"]
    )
    for f in generated
)

checks["All original findings preserved exactly once"] = (
    original_keys == generated_keys
)

checks["No duplicate generated finding records"] = (
    all(count == 1 for count in generated_keys.values())
)

required_fields = [
    "explanation",
    "evidence_limitations",
    "recommendation_review",
    "sources",
    "generation_method",
    "generation_status"
]

checks["Every finding has required explanation fields"] = all(
    all(field in item for field in required_fields)
    for item in generated
)

checks["Every explanation is non-empty"] = all(
    bool(item["explanation"].strip())
    for item in generated
)

checks["Every finding has three retrieved sources"] = all(
    len(item["sources"]) == 3
    for item in generated
)

checks["Every source has a citation"] = all(
    all(source.get("citation") for source in item["sources"])
    for item in generated
)

checks["Every finding retains its original recommendation"] = all(
    item["finding"]["recommendation"] ==
    item["recommendation_review"]
    for item in generated
)

status_counts = Counter(
    item["generation_status"] for item in generated
)

rule_counts = Counter(
    item["finding"]["rule_id"] for item in generated
)

checks["Only expected generation statuses are used"] = (
    set(status_counts).issubset({"GENERATED", "PARTIAL_EVIDENCE"})
)

checks["All FW-005 findings are marked partial"] = all(
    item["generation_status"] == "PARTIAL_EVIDENCE"
    for item in generated
    if item["finding"]["rule_id"] == "FW-005"
)

checks["No non-FW-005 findings are marked partial"] = all(
    item["generation_status"] == "GENERATED"
    for item in generated
    if item["finding"]["rule_id"] != "FW-005"
)

for name, passed in checks.items():
    print(
        f"[{'PASS' if passed else 'FAIL'}] {name}"
    )

print("\nFINDINGS BY RULE:")
for rule, count in sorted(rule_counts.items()):
    print(f"{rule}: {count}")

print("\nGENERATION STATUS:")
for status, count in sorted(status_counts.items()):
    print(f"{status}: {count}")

failed = [name for name, passed in checks.items() if not passed]

print("\n" + "=" * 65)

if failed:
    print("VALIDATION RESULT: FAIL")
    print("Failed checks:", len(failed))
    for name in failed:
        print("-", name)
else:
    print("VALIDATION RESULT: PASS")
    print("All structural and traceability checks passed.")

print("=" * 65)
