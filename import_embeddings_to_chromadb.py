import json
from pathlib import Path

import chromadb
import numpy as np

BASE_DIR = Path("knowledge_base/processed")
EMBEDDING_DIR = BASE_DIR / "embeddings"

DB_PATH = BASE_DIR / "chroma_db"
COLLECTION_NAME = "cloudsentinel_security_knowledge"

EMBEDDING_FILE = EMBEDDING_DIR / "chunk_embeddings.npy"
METADATA_FILE = EMBEDDING_DIR / "chunk_metadata.jsonl"
MANIFEST_FILE = EMBEDDING_DIR / "embedding_manifest.json"

BATCH_SIZE = 256

print("=" * 70)
print("CLOUDSENTINEL AI - CHROMADB KNOWLEDGE BASE IMPORT")
print("=" * 70)

# 1. Check input files
for path in [EMBEDDING_FILE, METADATA_FILE, MANIFEST_FILE]:
    if not path.exists():
        raise FileNotFoundError(f"Required file not found: {path}")

# 2. Load embedding matrix
print("\nLoading embeddings...")

embeddings = np.load(EMBEDDING_FILE)

if embeddings.dtype != np.float32:
    raise ValueError(f"Unexpected embedding dtype: {embeddings.dtype}")

if embeddings.ndim != 2 or embeddings.shape[1] != 384:
    raise ValueError(f"Unexpected embedding shape: {embeddings.shape}")

# 3. Load metadata
print("Loading chunk metadata...")

with METADATA_FILE.open("r", encoding="utf-8") as file:
    records = [json.loads(line) for line in file if line.strip()]

with MANIFEST_FILE.open("r", encoding="utf-8") as file:
    manifest = json.load(file)

if len(records) != len(embeddings):
    raise ValueError("Embedding and metadata counts do not match.")

if manifest["embedding_count"] != len(embeddings):
    raise ValueError("Manifest count does not match embeddings.")

ids = [record["chunk_id"] for record in records]

if len(ids) != len(set(ids)):
    raise ValueError("Duplicate chunk IDs detected.")

print("Embedding matrix:", embeddings.shape)
print("Metadata records:", len(records))
print("Unique chunk IDs: PASS")

# 4. Create persistent ChromaDB client
print("\nOpening persistent ChromaDB database...")

DB_PATH.mkdir(parents=True, exist_ok=True)

client = chromadb.PersistentClient(path=str(DB_PATH))

# 5. Create or reuse collection
collection = client.get_or_create_collection(
    name=COLLECTION_NAME,
    metadata={
        "description": "CloudSentinel AI CIS and NIST security knowledge base",
        "embedding_model": manifest["model_name"],
        "embedding_dimension": 384,
        "hnsw:space": "cosine"
    }
)

print("Collection:", COLLECTION_NAME)
print("Distance metric: cosine")

# 6. Import embeddings in batches
print("\nImporting vectors...")

for start in range(0, len(records), BATCH_SIZE):
    end = min(start + BATCH_SIZE, len(records))

    batch_records = records[start:end]

    batch_ids = [
        record["chunk_id"] for record in batch_records
    ]

    batch_documents = [
        record["text"] for record in batch_records
    ]

    batch_metadata = []

    for record in batch_records:
        metadata = {
            "source_file": record["source_file"],
            "page_number": int(record["page_number"])
        }

        optional_fields = [
            "source_type",
            "chunk_index_on_page",
            "character_count"
        ]

        for field in optional_fields:
            value = record.get(field)

            if value is not None:
                metadata[field] = value

        batch_metadata.append(metadata)

    batch_embeddings = embeddings[start:end].tolist()

    collection.upsert(
        ids=batch_ids,
        embeddings=batch_embeddings,
        documents=batch_documents,
        metadatas=batch_metadata
    )

    print(f"Imported {end}/{len(records)} chunks")

# 7. Verify collection count
print("\nVerifying collection...")

stored_count = collection.count()

print("Expected records:", len(records))
print("Stored records:", stored_count)

if stored_count != len(records):
    raise ValueError("ChromaDB record count mismatch.")

# 8. Verify a stored record
sample = collection.get(
    ids=[ids[0]],
    include=["documents", "metadatas", "embeddings"]
)

if len(sample["ids"]) != 1:
    raise ValueError("Sample record could not be retrieved.")

if sample["ids"][0] != ids[0]:
    raise ValueError("Retrieved ID does not match.")

if sample["documents"][0] != records[0]["text"]:
    raise ValueError("Retrieved text does not match.")

if sample["metadatas"][0]["page_number"] != int(records[0]["page_number"]):
    raise ValueError("Retrieved page metadata does not match.")

if len(sample["embeddings"][0]) != 384:
    raise ValueError("Retrieved embedding dimension is incorrect.")

print("Sample ID verification: PASS")
print("Sample text verification: PASS")
print("Sample metadata verification: PASS")
print("Sample vector dimension: PASS")

print("\n" + "=" * 70)
print("CHROMADB IMPORT SUMMARY")
print("=" * 70)

print("Database directory:", DB_PATH)
print("Collection:", COLLECTION_NAME)
print("Total stored chunks:", stored_count)
print("Embedding dimensions: 384")
print("Distance metric: cosine")

print("\nIMPORT STATUS: PASS")
print("CloudSentinel security knowledge base imported successfully.")

print("=" * 70)
