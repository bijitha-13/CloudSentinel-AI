from pathlib import Path
from pypdf import PdfReader
import json

SOURCE_DIR = Path("knowledge_base/raw")
OUTPUT_DIR = Path("knowledge_base/processed/extracted")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

pdf_files = sorted(SOURCE_DIR.rglob("*.pdf"))
manifest = []

print("=" * 75)
print("CLOUDSENTINEL AI - PDF TEXT EXTRACTION")
print("=" * 75)

for pdf_path in pdf_files:
    print(f"\nProcessing: {pdf_path.name}")

    try:
        reader = PdfReader(str(pdf_path))

        extracted_pages = []
        page_stats = []

        for page_number, page in enumerate(reader.pages, start=1):
            page_text = page.extract_text() or ""

            extracted_pages.append(
                f"\n\n========== PAGE {page_number} ==========\n\n"
                + page_text
            )

            page_stats.append({
                "page": page_number,
                "characters": len(page_text),
                "empty": len(page_text.strip()) == 0
            })

        full_text = "".join(extracted_pages)

        output_file = OUTPUT_DIR / f"{pdf_path.stem}.txt"
        output_file.write_text(full_text, encoding="utf-8")

        total_chars = sum(item["characters"] for item in page_stats)
        empty_pages = sum(item["empty"] for item in page_stats)

        document_info = {
            "source_file": str(pdf_path),
            "output_file": str(output_file),
            "total_pages": len(reader.pages),
            "total_characters": total_chars,
            "empty_pages": empty_pages,
            "page_statistics": page_stats
        }

        manifest.append(document_info)

        print(f"Pages: {len(reader.pages)}")
        print(f"Extracted characters: {total_chars}")
        print(f"Empty pages: {empty_pages}")
        print(f"Output: {output_file}")

    except Exception as error:
        print(f"ERROR: {error}")

manifest_file = OUTPUT_DIR / "extraction_manifest.json"
manifest_file.write_text(
    json.dumps(manifest, indent=4, ensure_ascii=False),
    encoding="utf-8"
)

print("\n" + "=" * 75)
print(f"PDF files discovered: {len(pdf_files)}")
print(f"Successfully extracted: {len(manifest)}")
print(f"Manifest: {manifest_file}")
print("EXTRACTION FINISHED")
print("=" * 75)
