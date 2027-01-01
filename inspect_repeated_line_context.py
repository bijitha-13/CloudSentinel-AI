from pathlib import Path
from collections import defaultdict
import re
import json

SOURCE_DIR = Path("knowledge_base/processed/extracted")
REVIEW_FILE = Path("knowledge_base/processed/review/repeated_line_review.json")
OUTPUT_FILE = Path("knowledge_base/processed/review/repeated_line_context.txt")

reports = json.loads(REVIEW_FILE.read_text(encoding="utf-8"))

output = []

for report in reports:
    filename = report["source_file"]
    file_path = SOURCE_DIR / filename

    if not file_path.exists():
        continue

    text = file_path.read_text(encoding="utf-8")
    sections = re.split(
        r"========== PAGE (\d+) ==========",
        text
    )

    pages = {}

    for index in range(1, len(sections), 2):
        page_number = int(sections[index])
        pages[page_number] = sections[index + 1].splitlines()

    output.append("=" * 90)
    output.append(f"DOCUMENT: {filename}")
    output.append("=" * 90)

    for candidate in report["candidates"]:
        target = candidate["text"]

        output.append("")
        output.append("-" * 90)
        output.append(f"REPEATED TEXT: {target}")
        output.append(
            f"OCCURRENCES: {candidate['page_occurrences']}"
        )
        output.append("-" * 90)

        shown = 0

        for page_number, lines in pages.items():
            for line_index, line in enumerate(lines):
                normalized = re.sub(r"\s+", " ", line).strip()

                if normalized != target:
                    continue

                output.append(f"\nPAGE {page_number}:")

                start = max(0, line_index - 2)
                end = min(len(lines), line_index + 3)

                for context_line in lines[start:end]:
                    output.append(f"  {context_line.strip()}")

                shown += 1

                if shown >= 3:
                    break

            if shown >= 3:
                break

OUTPUT_FILE.write_text(
    "\n".join(output),
    encoding="utf-8"
)

print("=" * 70)
print("REPEATED-LINE CONTEXT INSPECTION COMPLETE")
print(f"Documents inspected: {len(reports)}")
print(f"Output: {OUTPUT_FILE}")
print("=" * 70)
