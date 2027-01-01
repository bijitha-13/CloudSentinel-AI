from pathlib import Path
import json
import re
import hashlib
from collections import Counter

CONFIG_PATH = Path("knowledge_base/config/chunking_config.json")

# utf-8-sig also handles a possible Windows PowerShell UTF-8 BOM.
config = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))

SOURCE_DIR = Path(config["input_directory"])
OUTPUT_DIR = Path(config["output_directory"])

TARGET = config["target_chunk_size"]
MAX_SIZE = config["max_chunk_size"]
OVERLAP = config["chunk_overlap"]
MIN_SIZE = config["min_chunk_size"]

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def split_pages(document_text):
    """Return page number and page text, preserving original page mapping."""
    sections = re.split(
        r"========== PAGE (\d+) ==========",
        document_text
    )

    pages = []

    for index in range(1, len(sections), 2):
        page_number = int(sections[index])
        page_text = sections[index + 1].strip()

        if page_text:
            pages.append((page_number, page_text))

    return pages


def choose_boundary(text, start, preferred_end, maximum_end):
    """Choose a natural paragraph, sentence, or word boundary."""
    if maximum_end >= len(text):
        return len(text)

    lower_bound = min(start + MIN_SIZE, preferred_end)

    # Prefer a paragraph boundary.
    paragraph_positions = [
        match.end()
        for match in re.finditer(r"\n\s*\n", text[start:maximum_end])
    ]
    paragraph_positions = [
        start + position for position in paragraph_positions
        if start + position >= lower_bound
    ]

    if paragraph_positions:
        before = [p for p in paragraph_positions if p <= preferred_end]
        if before:
            return before[-1]
        return paragraph_positions[0]

    # Otherwise prefer a sentence boundary.
    sentence_positions = [
        match.end()
        for match in re.finditer(r'[.!?]["\')\]]?\s+', text[start:maximum_end])
    ]
    sentence_positions = [
        start + position for position in sentence_positions
        if start + position >= lower_bound
    ]

    if sentence_positions:
        before = [p for p in sentence_positions if p <= preferred_end]
        if before:
            return before[-1]
        return sentence_positions[0]

    # Otherwise split at a whitespace boundary.
    whitespace_positions = [
        match.end()
        for match in re.finditer(r"\s+", text[start:maximum_end])
    ]
    whitespace_positions = [
        start + position for position in whitespace_positions
        if start + position >= lower_bound
    ]

    if whitespace_positions:
        before = [p for p in whitespace_positions if p <= preferred_end]
        if before:
            return before[-1]
        return whitespace_positions[0]

    # Last resort: hard character boundary.
    return maximum_end


def chunk_page(text):
    """Split one page into overlapping chunks."""
    text = text.strip()

    if not text:
        return []

    if len(text) <= MAX_SIZE:
        return [text]

    chunks = []
    start = 0

    while start < len(text):
        preferred_end = min(start + TARGET, len(text))
        maximum_end = min(start + MAX_SIZE, len(text))

        if maximum_end == len(text):
            end = len(text)
        else:
            end = choose_boundary(
                text,
                start,
                preferred_end,
                maximum_end
            )

        if end <= start:
            end = maximum_end

        chunk_text = text[start:end].strip()

        if chunk_text:
            chunks.append(chunk_text)

        if end >= len(text):
            break

        # Move forward with controlled overlap.
        next_start = max(start + 1, end - OVERLAP)

        # Avoid beginning the next chunk in the middle of a word.
        while (
            next_start < end
            and next_start < len(text)
            and not text[next_start - 1].isspace()
            and not text[next_start].isspace()
        ):
            next_start += 1

        start = next_start

    return chunks


def make_chunk_id(filename, page_number, chunk_index):
    identity = f"{filename}|{page_number}|{chunk_index}"
    digest = hashlib.sha1(identity.encode("utf-8")).hexdigest()[:8]
    return f"{Path(filename).stem}_p{page_number:04d}_c{chunk_index:03d}_{digest}"


all_chunks = []
document_summaries = []

source_files = sorted(SOURCE_DIR.glob("*.txt"))

if not source_files:
    raise SystemExit(f"No cleaned text files found in {SOURCE_DIR}")

for source_path in source_files:
    document_text = source_path.read_text(encoding="utf-8")
    pages = split_pages(document_text)

    document_chunks = []
    page_chunk_counts = Counter()

    for page_number, page_text in pages:
        page_chunks = chunk_page(page_text)

        for chunk_index, chunk_text in enumerate(page_chunks, start=1):
            chunk = {
                "chunk_id": make_chunk_id(
                    source_path.name,
                    page_number,
                    chunk_index
                ),
                "source_file": source_path.name,
                "source_type": (
                    "CIS Google Cloud Benchmark"
                    if source_path.name.startswith("CIS_")
                    else "NIST security guidance"
                ),
                "page_number": page_number,
                "chunk_index_on_page": chunk_index,
                "character_count": len(chunk_text),
                "text": chunk_text
            }

            document_chunks.append(chunk)
            all_chunks.append(chunk)
            page_chunk_counts[page_number] += 1

    output_path = OUTPUT_DIR / f"{source_path.stem}.jsonl"

    with output_path.open("w", encoding="utf-8", newline="\n") as file:
        for chunk in document_chunks:
            file.write(json.dumps(chunk, ensure_ascii=False) + "\n")

    sizes = [chunk["character_count"] for chunk in document_chunks]

    document_summaries.append({
        "source_file": source_path.name,
        "output_file": str(output_path),
        "source_pages_with_text": len(pages),
        "chunks_created": len(document_chunks),
        "minimum_chunk_characters": min(sizes, default=0),
        "maximum_chunk_characters": max(sizes, default=0),
        "average_chunk_characters": (
            round(sum(sizes) / len(sizes), 2) if sizes else 0
        ),
        "chunks_over_maximum": sum(size > MAX_SIZE for size in sizes),
        "pages_without_chunks": [
            page for page, text in pages
            if not page_chunk_counts[page]
        ]
    })

# Also create one combined JSONL file for later embedding.
combined_path = OUTPUT_DIR / "all_chunks.jsonl"

with combined_path.open("w", encoding="utf-8", newline="\n") as file:
    for chunk in all_chunks:
        file.write(json.dumps(chunk, ensure_ascii=False) + "\n")

report = {
    "configuration": config,
    "documents_processed": len(document_summaries),
    "total_chunks": len(all_chunks),
    "total_chunks_over_maximum": sum(
        item["chunks_over_maximum"] for item in document_summaries
    ),
    "documents": document_summaries,
    "combined_output": str(combined_path)
}

report_path = OUTPUT_DIR / "chunking_report.json"
report_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("=" * 70)
print("CLOUDSENTINEL DOCUMENT CHUNKING COMPLETE")
print("=" * 70)

for item in document_summaries:
    print(f"\n{item['source_file']}")
    print("  Source pages:", item["source_pages_with_text"])
    print("  Chunks created:", item["chunks_created"])
    print("  Average characters:", item["average_chunk_characters"])
    print("  Largest chunk:", item["maximum_chunk_characters"])
    print("  Chunks over maximum:", item["chunks_over_maximum"])

print("\nDocuments processed:", len(document_summaries))
print("Total chunks:", len(all_chunks))
print("Combined JSONL:", combined_path)
print("Chunking report:", report_path)
print("=" * 70)
