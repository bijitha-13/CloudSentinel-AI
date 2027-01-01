import json
from pathlib import Path

path = Path("reports/security_findings_explanations_sample.json")
data = json.loads(path.read_text(encoding="utf-8"))

for finding in data["findings"]:
    print("\n" + "=" * 60)
    print("FINDING:", finding.get("rule_id"))
    print("STATUS:", finding.get("explanation_status"))

    if finding.get("error"):
        print("ERROR:", finding["error"])

    print("\nSOURCES:")
    for source in finding.get("sources", []):
        print(
            source.get("citation"),
            "| distance:",
            source.get("distance")
        )

    if finding.get("explanation"):
        print("\nEXPLANATION LENGTH:", len(finding["explanation"]))
