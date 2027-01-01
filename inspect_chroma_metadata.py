from collections import Counter
from pathlib import Path

import chromadb

DB_PATH = Path("knowledge_base/processed/chroma_db")
COLLECTION_NAME = "cloudsentinel_security_knowledge"

client = chromadb.PersistentClient(path=str(DB_PATH))
collection = client.get_collection(name=COLLECTION_NAME)

result = collection.get(
    limit=4648,
    include=["metadatas"]
)

source_types = Counter()
source_files = Counter()

for metadata in result["metadatas"]:
    source_types[metadata.get("source_type", "MISSING")] += 1
    source_files[metadata.get("source_file", "MISSING")] += 1

print("=" * 65)
print("CHROMADB METADATA INSPECTION")
print("=" * 65)

print("\nSOURCE TYPES")
for name, count in source_types.items():
    print(f"{name}: {count}")

print("\nSOURCE FILES")
for name, count in source_files.items():
    print(f"{name}: {count}")

print("\nTOTAL RECORDS:", len(result["ids"]))
print("=" * 65)
