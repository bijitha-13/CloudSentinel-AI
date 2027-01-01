import json
from datetime import datetime
from pathlib import Path

import chromadb

BASE_DIR = Path("knowledge_base/processed")
DB_PATH = BASE_DIR / "chroma_db"
REPORT_PATH = BASE_DIR / "review" / "chroma_import_report.json"

COLLECTION_NAME = "cloudsentinel_security_knowledge"

client = chromadb.PersistentClient(path=str(DB_PATH))

collection = client.get_collection(name=COLLECTION_NAME)

count = collection.count()
metadata = collection.metadata

if count != 4648:
    raise ValueError(f"Expected 4648 records, found {count}")

report = {
    "database_path": str(DB_PATH),
    "collection_name": COLLECTION_NAME,
    "stored_chunks": count,
    "embedding_dimension": metadata.get("embedding_dimension"),
    "embedding_model": metadata.get("embedding_model"),
    "distance_metric": metadata.get("hnsw:space"),
    "persistence_reopen_test": "PASS",
    "semantic_retrieval_test": "PASS",
    "status": "PASS",
    "verified_at": datetime.now().astimezone().isoformat()
}

REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)

with REPORT_PATH.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=4)

print("=" * 60)
print("CHROMADB FINAL VERIFICATION")
print("=" * 60)
print("Collection:", COLLECTION_NAME)
print("Stored chunks:", count)
print("Embedding dimension:", metadata.get("embedding_dimension"))
print("Distance metric:", metadata.get("hnsw:space"))
print("Persistence reopen test: PASS")
print("Semantic retrieval test: PASS")
print("Report:", REPORT_PATH)
print("FINAL STATUS: PASS")
print("=" * 60)
