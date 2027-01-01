from pathlib import Path
import re
import json
from datetime import datetime, timezone

SOURCE_DIR = Path("knowledge_base/processed/extracted")
OUTPUT_DIR = Path("knowledge_base/processed/cleaned")
REPORT_DIR = Path("knowledge_base/processed/review")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Exact, document-specific running-header rules.
# Pages before the specified threshold are preserved.
RULES = {
    "NIST_AI_100-1_AI_RMF.txt": {
        "start_page": 5,
        "exact": {
            "NIST AI 100-1 AI RMF 1.0"
        }
    },
    "NIST_AI_100-2_E2025_Adversarial_Machine_Learning.txt": {
        "start_page": 3,
        "exact": {
            "NIST AI 100-2e2025",
            "March 2025"
        }
    },
    "NIST_SP_800-207_Zero_Trust.txt": {
        "start_page": 4,
        "exact": {
            "NIST SP 800-207 ZERO TRUST ARCHITECTURE",
            "This publication is available free of charge from: https://doi.org/10.6028/NIST.SP.800-207"
        }
    },
    "NIST_SP_800-53_Rev5.txt": {
        "start_page": 3,
        "exact": {
            "NIST SP 800-53, REV. 5 SECURITY AND PRIVACY CONTROLS FOR INFORMATION SYSTEMS AND ORGANIZATIONS",
            "This publication is available free of charge from: https://doi.org/10.6028/NIST.SP.800-53r5"
        },
        "patterns": [
            r"^_+$"
        ]
    },
    "NIST_SP_800-61_Rev3_Incident_Response.txt": {
        "start_page": 3,
        "exact": {
            "NIST SP 800-61r3 Incident Response Recommendations and",
            "April 2025 Considerations for Cyber Risk Management"
        }
    }
}

def normalize(line):
    return re.sub(r"\s+", " ", line).strip()

results = []
total_removed = 0

for source_path in sorted(SOURCE_DIR.glob("*.txt")):
    original = source_path.read_text(encoding="utf-8")
    rules = RULES.get(source_path.name, {})

    sections = re.split(
        r"(========== PAGE \d+ ==========)",
        original
    )

    cleaned_parts = []
    current_page = None
    removed_lines = []

    for section in sections:
        marker = re.fullmatch(
            r"========== PAGE (\d+) ==========",
            section
        )

        if marker:
            current_page = int(marker.group(1))
            cleaned_parts.append(section)
            continue

        lines = section.splitlines()
        kept_lines = []

        for line in lines:
            normalized = normalize(line)
            should_remove = False

            if current_page is not None:
                start_page = rules.get("start_page", 999999)

                if current_page >= start_page:
                    if normalized in rules.get("exact", set()):
                        should_remove = True

                    for pattern in rules.get("patterns", []):
                        if re.fullmatch(pattern, normalized):
                            should_remove = True

            if should_remove:
                removed_lines.append({
                    "page": current_page,
                    "text": normalized
                })
            else:
                kept_lines.append(line)

        cleaned_section = "\n".join(kept_lines)

        # Conservative whitespace normalization:
        # collapse 3+ blank lines to 2; preserve paragraph breaks.
        cleaned_section = re.sub(
            r"\n[ \t]*\n(?:[ \t]*\n)+",
            "\n\n",
            cleaned_section
        )

        cleaned_parts.append(cleaned_section)

    cleaned_text = "".join(cleaned_parts)

    output_path = OUTPUT_DIR / source_path.name
    output_path.write_text(cleaned_text, encoding="utf-8")

    original_pages = len(re.findall(
        r"========== PAGE \d+ ==========",
        original
    ))
    cleaned_pages = len(re.findall(
        r"========== PAGE \d+ ==========",
        cleaned_text
    ))

    total_removed += len(removed_lines)

    results.append({
        "source_file": source_path.name,
        "output_file": str(output_path),
        "original_characters": len(original),
        "cleaned_characters": len(cleaned_text),
        "original_pages": original_pages,
        "cleaned_pages": cleaned_pages,
        "removed_running_header_lines": len(removed_lines),
        "removed_line_details": removed_lines
    })

report = {
    "created_utc": datetime.now(timezone.utc).isoformat(),
    "method": "Conservative document-specific running-header removal",
    "original_extracted_files_modified": False,
    "documents_processed": len(results),
    "total_removed_running_header_lines": total_removed,
    "documents": results
}

report_path = REPORT_DIR / "cleaning_report.json"
report_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("=" * 70)
print("CLOUDSENTINEL DOCUMENT CLEANING COMPLETE")
print("=" * 70)

for item in results:
    print(f"\n{item['source_file']}")
    print(f"  Pages: {item['original_pages']} -> {item['cleaned_pages']}")
    print(f"  Characters: {item['original_characters']} -> {item['cleaned_characters']}")
    print(f"  Running-header lines removed: {item['removed_running_header_lines']}")

print("\nDocuments processed:", len(results))
print("Total running-header lines removed:", total_removed)
print("Cleaned folder:", OUTPUT_DIR)
print("Cleaning report:", report_path)
