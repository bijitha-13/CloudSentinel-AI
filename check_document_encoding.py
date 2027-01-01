from pathlib import Path
import json

CLEAN_DIR = Path("knowledge_base/processed/cleaned")

SUSPICIOUS = [
    "â€™", "â€œ", "â€", "â€“", "â€”",
    "ï¬", "Ã", "\ufffd"
]

report = []

for path in sorted(CLEAN_DIR.glob("*.txt")):
    text = path.read_text(encoding="utf-8")
    counts = {
        marker: text.count(marker)
        for marker in SUSPICIOUS
        if marker in text
    }

    report.append({
        "file": path.name,
        "suspicious_character_sequences": counts,
        "total_suspicious_occurrences": sum(counts.values())
    })

    print("\n" + path.name)
    print("  Suspicious sequences:", counts or "None")
    print("  Total occurrences:", sum(counts.values()))

output = Path("knowledge_base/processed/review/encoding_quality_report.json")
output.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("\nEncoding report:", output)
