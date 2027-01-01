import chromadb
import numpy as np
from pathlib import Path

DB_PATH = Path("knowledge_base/processed/chroma_test")

print("=" * 60)
print("CLOUDSENTINEL CHROMADB INSTALLATION TEST")
print("=" * 60)

client = chromadb.PersistentClient(path=str(DB_PATH))

collection = client.get_or_create_collection(
    name="cloudsentinel_test",
    metadata={"description": "ChromaDB installation test"}
)

sample_vector = np.random.default_rng(42).random(384).tolist()

collection.upsert(
    ids=["test_chunk_001"],
    embeddings=[sample_vector],
    documents=["Google Cloud storage buckets should enforce uniform bucket-level access."],
    metadatas=[{
        "source": "test_document",
        "page_number": 1
    }]
)

print("\nStored sample vector.")

result = collection.query(
    query_embeddings=[sample_vector],
    n_results=1
)

print("\nRETRIEVAL RESULT")
print("Retrieved ID:", result["ids"][0][0])
print("Retrieved document:", result["documents"][0][0])
print("Retrieved metadata:", result["metadatas"][0][0])

assert result["ids"][0][0] == "test_chunk_001"

print("\nVALIDATION: PASS")
print("ChromaDB successfully stored and retrieved a vector.")
print("Persistent database:", DB_PATH)

client.delete_collection("cloudsentinel_test")

print("Test collection cleaned up.")
print("=" * 60)
