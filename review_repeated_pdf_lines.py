from pathlib import Path
from collections import Counter, defaultdict
import re
import json

SOURCE_DIR = Path("knowledge_base/processed/extracted")
OUTPUT_DIR = Path("knowledge_base/processed/review")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

page_pattern = re.compile(
    r"========== PAGE (\d+) =========="
)

reports = []

for file_path in sorted(SOURCE_DIR.glob("*.txt")):
    if file_path.name == "extraction_manifest.json":
        continue

    print(f"\nReviewing: {file_path.name}")

    text = file_path.read_text(encoding="utf-8")
    sections = page_pattern.split(text)

    page_lines = defaultdict(set)

    for index in range(1, len(sections), 2):
        page_number = int(sections[index])
        page_text = sections[index + 1]

        for line in page_text.splitlines():
            normalized = re.sub(r"\s+", " ", line).strip()

            if len(normalized) < 8:
                continue

            page_lines[normalized].add(page_number)

    total_pages = len(re.findall(page_pattern, text))
    minimum_occurrences = max(3, int(total_pages * 0.25))

    candidates = []

    for line, pages in page_lines.items():
        if len(pages) >= minimum_occurrences:
            candidates.append({
                "text": line,
                "page_occurrences": len(pages),
                "sample_pages": sorted(pages)[:10]
            })

    candidates.sort(
        key=lambda item: item["page_occurrences"],
        reverse=True
    )

    report = {
        "source_file": file_path.name,
        "total_pages": total_pages,
        "minimum_occurrences": minimum_occurrences,
        "candidate_count": len(candidates),
        "candidates": candidates
    }

    reports.append(report)

    print(f"Pages: {total_pages}")
    print(f"Repeated-line candidates: {len(candidates)}")

    for item in candidates[:10]:
        print(
            f"  [{item['page_occurrences']} pages] "
            f"{item['text'][:120]}"
        )

report_file = OUTPUT_DIR / "repeated_line_review.json"

report_file.write_text(
    json.dumps(reports, indent=4, ensure_ascii=False),
    encoding="utf-8"
)

print("\n" + "=" * 70)
print("REPEATED-LINE REVIEW COMPLETE")
print(f"Documents reviewed: {len(reports)}")
print(f"Review report: {report_file}")
print("Original extracted text files were not modified.")
print("=" * 70)
