from pathlib import Path
import json
import re
import hashlib
from collections import Counter

BASE = Path("knowledge_base/processed")
SOURCE_DIR = BASE / "cleaned"
CHUNK_DIR = BASE / "chunks"
REPORT_DIR = BASE / "review"

MAX_SIZE = 1200

errors = []
document_results = []
all_individual_chunks = []
all_ids = []

def load_jsonl(path):
    records = []
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                errors.append(f"{path.name}: blank line at {line_number}")
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                errors.append(
                    f"{path.name}: invalid JSON at line {line_number}: {exc}"
                )
    return records

def get_source_pages(path):
    content = path.read_text(encoding="utf-8")
    sections = re.split(
        r"========== PAGE (\d+) ==========",
        content
    )
    pages = {}
    for index in range(1, len(sections), 2):
        page_number = int(sections[index])
        page_text = sections[index + 1].strip()
        if page_text:
            pages[page_number] = page_text
    return pages

source_files = sorted(SOURCE_DIR.glob("*.txt"))

if not source_files:
    raise SystemExit(f"No cleaned source files found: {SOURCE_DIR}")

print("=" * 70)
print("CLOUDSENTINEL CHUNK VALIDATION")
print("=" * 70)

for source_path in source_files:
    output_path = CHUNK_DIR / f"{source_path.stem}.jsonl"

    if not output_path.exists():
        errors.append(f"Missing individual JSONL: {output_path}")
        continue

    source_pages = get_source_pages(source_path)
    chunks = load_jsonl(output_path)
    all_individual_chunks.extend(chunks)

    page_counts = Counter()
    page_indexes = {}
    document_ids = []

    for position, chunk in enumerate(chunks, start=1):
        required_fields = {
            "chunk_id",
            "source_file",
            "source_type",
            "page_number",
            "chunk_index_on_page",
            "character_count",
            "text"
        }

        missing = required_fields - set(chunk)
        if missing:
            errors.append(
                f"{output_path.name}: record {position} missing {sorted(missing)}"
            )
            continue

        if chunk["source_file"] != source_path.name:
            errors.append(
                f"{output_path.name}: incorrect source_file at record {position}"
            )

        page = chunk["page_number"]
        chunk_index = chunk["chunk_index_on_page"]
        text = chunk["text"]

        if not isinstance(page, int) or page not in source_pages:
            errors.append(
                f"{output_path.name}: invalid source page at record {position}"
            )
            continue

        if not isinstance(chunk_index, int) or chunk_index < 1:
            errors.append(
                f"{output_path.name}: invalid chunk index at record {position}"
            )

        if not isinstance(text, str) or not text.strip():
            errors.append(
                f"{output_path.name}: empty chunk text at record {position}"
            )
            continue

        actual_length = len(text)

        if chunk["character_count"] != actual_length:
            errors.append(
                f"{output_path.name}: character_count mismatch at record {position}"
            )

        if actual_length > MAX_SIZE:
            errors.append(
                f"{output_path.name}: chunk exceeds {MAX_SIZE} characters"
            )

        if text not in source_pages[page]:
            errors.append(
                f"{output_path.name}: chunk text not found on recorded page "
                f"{page}, record {position}"
            )

        expected_id_base = (
            f"{source_path.name}|{page}|{chunk_index}"
        )
        expected_digest = hashlib.sha1(
            expected_id_base.encode("utf-8")
        ).hexdigest()[:8]
        expected_id = (
            f"{source_path.stem}_p{page:04d}_c{chunk_index:03d}_{expected_digest}"
        )

        if chunk["chunk_id"] != expected_id:
            errors.append(
                f"{output_path.name}: incorrect chunk ID at record {position}"
            )

        document_ids.append(chunk["chunk_id"])
        all_ids.append(chunk["chunk_id"])
        page_counts[page] += 1
        page_indexes.setdefault(page, []).append(chunk_index)

    for page, indexes in page_indexes.items():
        expected_indexes = list(range(1, len(indexes) + 1))
        if sorted(indexes) != expected_indexes:
            errors.append(
                f"{output_path.name}: non-contiguous chunk indexes on page {page}"
            )

    missing_pages = set(source_pages) - set(page_counts)
    if missing_pages:
        errors.append(
            f"{output_path.name}: source pages without chunks: "
            f"{sorted(missing_pages)}"
        )

    duplicate_document_ids = [
        chunk_id for chunk_id, count in Counter(document_ids).items()
        if count > 1
    ]
    if duplicate_document_ids:
        errors.append(f"{output_path.name}: duplicate chunk IDs found")

    document_results.append({
        "source_file": source_path.name,
        "source_pages_with_text": len(source_pages),
        "chunks": len(chunks),
        "pages_with_chunks": len(page_counts),
        "missing_pages": sorted(missing_pages),
        "status": "PASS" if not missing_pages else "FAIL"
    })

combined_path = CHUNK_DIR / "all_chunks.jsonl"

if not combined_path.exists():
    errors.append("Combined all_chunks.jsonl file is missing.")
    combined_chunks = []
else:
    combined_chunks = load_jsonl(combined_path)

individual_ids = [c.get("chunk_id") for c in all_individual_chunks]
combined_ids = [c.get("chunk_id") for c in combined_chunks]

if individual_ids != combined_ids:
    errors.append(
        "Combined JSONL does not match individual JSONL records in order."
    )

duplicate_ids = [
    chunk_id for chunk_id, count in Counter(all_ids).items()
    if count > 1
]
if duplicate_ids:
    errors.append(f"Duplicate chunk IDs across documents: {len(duplicate_ids)}")

if len(all_individual_chunks) != len(combined_chunks):
    errors.append(
        "Individual and combined JSONL chunk counts do not match."
    )

report = {
    "documents_checked": len(document_results),
    "individual_chunk_count": len(all_individual_chunks),
    "combined_chunk_count": len(combined_chunks),
    "unique_chunk_ids": len(set(all_ids)),
    "duplicate_chunk_ids": len(duplicate_ids),
    "errors": errors,
    "documents": document_results,
    "overall_status": "PASS" if not errors else "FAIL"
}

REPORT_DIR.mkdir(parents=True, exist_ok=True)
report_path = REPORT_DIR / "chunk_validation_report.json"
report_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("\nDOCUMENT VALIDATION")
for item in document_results:
    print(f"\n{item['source_file']}")
    print("  Source pages:", item["source_pages_with_text"])
    print("  Chunks:", item["chunks"])
    print("  Pages with chunks:", item["pages_with_chunks"])
    print("  Missing pages:", len(item["missing_pages"]))
    print("  Status:", item["status"])

print("\nOVERALL VALIDATION")
print("Documents checked:", len(document_results))
print("Individual JSONL chunks:", len(all_individual_chunks))
print("Combined JSONL chunks:", len(combined_chunks))
print("Unique chunk IDs:", len(set(all_ids)))
print("Duplicate chunk IDs:", len(duplicate_ids))
print("Validation errors:", len(errors))
print("Validation report:", report_path)

if errors:
    print("\nERROR DETAILS")
    for error in errors[:30]:
        print("-", error)
    if len(errors) > 30:
        print(f"... and {len(errors) - 30} additional errors")

print("\nOVERALL STATUS:", report["overall_status"])
print("=" * 70)
