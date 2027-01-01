import json
from pathlib import Path

path = Path("reports/iam_security_findings_report.json")

data = json.loads(path.read_text(encoding="utf-8-sig"))

print("ROOT TYPE:", type(data).__name__)

if isinstance(data, dict):
    print("\nROOT KEYS:", list(data.keys()))

    for key, value in data.items():
        if isinstance(value, list):
            print(f"\n{key}: {len(value)} records")
            if value:
                print("FIRST RECORD:")
                print(json.dumps(value[0], indent=2)[:5000])
        elif not isinstance(value, (dict, list)):
            print(f"{key}: {value}")
