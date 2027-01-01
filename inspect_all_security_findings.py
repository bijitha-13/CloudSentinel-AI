import csv

path = "reports/security_findings.csv"

with open(path, "r", encoding="utf-8-sig", newline="") as file:
    reader = csv.DictReader(file)
    findings = list(reader)

print("TOTAL FINDINGS:", len(findings))

for index, finding in enumerate(findings, start=1):
    print("\n" + "=" * 65)
    print("FINDING:", index)
    print("RULE ID:", finding.get("rule_id"))
    print("TITLE:", finding.get("title"))
    print("SEVERITY:", finding.get("severity"))
    print("RESOURCE:", finding.get("resource"))
    print("EVIDENCE:", finding.get("evidence"))
    print("RECOMMENDATION:", finding.get("recommendation"))

