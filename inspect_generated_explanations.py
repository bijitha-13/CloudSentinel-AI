import json
from pathlib import Path

path = Path("reports/security_finding_explanations_report.json")

with path.open("r", encoding="utf-8") as file:
    report = json.load(file)

for index, item in enumerate(report["findings"], start=1):
    finding = item["finding"]

    print("\n" + "=" * 85)
    print(f"FINDING {index}: {finding['rule_id']} | {finding['severity']}")
    print("RESOURCE:", finding["resource"])
    print("ORIGINAL EVIDENCE:", finding["evidence"])
    print("STATUS:", item["generation_status"])

    print("\nEXPLANATION:")
    print(item["explanation"])

    print("\nEVIDENCE LIMITATIONS:")
    print(item["evidence_limitations"])

    print("\nRECOMMENDATION:")
    print(item["recommendation_review"])

    print("\nRETRIEVED SOURCES:")
    for source in item["sources"]:
        print("-", source["citation"])
        print("  Distance:", source["distance"])
        print("  Assessment:", source["relevance_assessment"])
        print("  Excerpt:", source["excerpt"][:300].replace("\n", " "))

print("\nEXPLANATION QUALITY INSPECTION COMPLETED")
