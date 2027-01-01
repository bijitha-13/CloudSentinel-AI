from pathlib import Path
from pypdf import PdfReader

root = Path("knowledge_base/raw")
pdf_files = sorted(root.rglob("*.pdf"))

print("=" * 75)
print("CLOUDSENTINEL AI - KNOWLEDGE BASE PDF INSPECTION")
print("=" * 75)
print(f"PDF files found: {len(pdf_files)}")

for pdf_path in pdf_files:
    print("\n" + "-" * 75)
    print(f"FILE: {pdf_path.name}")

    try:
        reader = PdfReader(str(pdf_path))
        print(f"PAGES: {len(reader.pages)}")

        sample = ""
        for page in reader.pages[:3]:
            sample += (page.extract_text() or "") + "\n"

        cleaned_sample = " ".join(sample.split())

        print(f"EXTRACTED CHARACTERS (first 3 pages): {len(sample)}")
        print("SAMPLE:")
        print(cleaned_sample[:700] if cleaned_sample else "[NO TEXT EXTRACTED]")

        if len(cleaned_sample) == 0:
            print("STATUS: REVIEW REQUIRED - No extractable text")
        elif len(cleaned_sample) < 100:
            print("STATUS: REVIEW REQUIRED - Very little text")
        else:
            print("STATUS: TEXT EXTRACTION AVAILABLE")

    except Exception as error:
        print(f"STATUS: ERROR - {error}")

print("\n" + "=" * 75)
print("INSPECTION FINISHED")
print("=" * 75)
