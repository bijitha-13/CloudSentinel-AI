
from pathlib import Path
from pypdf import PdfReader

nist_folder = Path("knowledge_base/raw/nist")

for pdf_path in sorted(nist_folder.glob("*.pdf")):
    print("\n" + "=" * 75)
    print("FILE:", pdf_path.name)

    try:
        reader = PdfReader(str(pdf_path))

        print("PAGES:", len(reader.pages))
        print("METADATA:", reader.metadata)

        first_page = reader.pages[0].extract_text() or ""

        print("\nFIRST PAGE TEXT:")
        print(first_page[:2500])

    except Exception as error:
        print("ERROR:", error)
