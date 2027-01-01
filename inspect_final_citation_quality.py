import json
from pathlib import Path

path = Path("reports/security_finding_explanations_report.json")
report = json.loads(path.read_text(encoding="utf-8"))

seen = set()

for item in report["findings"]:
    finding = item["finding"]
    rule_id = finding["rule_id"]

    if rule_id in seen:
        continue

    seen.add(rule_id)

    print("\n" + "=" * 80)
    print(
        rule_id,
        "| Resource:", finding.get("resource"),
        "| Generation:", item.get("generation_status"),
        "| Citation refresh:", item.get("source_refresh_status")
    )

    print("\nExplanation:")
    print(item.get("explanation", "MISSING"))

    print("\nSaved sources:")
    for source in item.get("sources", []):
        print("\n", source.get("citation"))
        print("Assessment:", source.get("relevance_assessment"))
        print("Distance:", source.get("distance"))
        print("Excerpt:")
        print(source.get("excerpt", "MISSING"))
