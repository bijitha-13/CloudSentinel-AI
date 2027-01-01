import json
from pathlib import Path

import numpy as np

BASE = Path("knowledge_base/processed")
EMBEDDING_DIR = BASE / "embeddings"

embedding_file = EMBEDDING_DIR / "chunk_embeddings.npy"
metadata_file = EMBEDDING_DIR / "chunk_metadata.jsonl"
manifest_file = EMBEDDING_DIR / "embedding_manifest.json"
source_file = BASE / "chunks" / "all_chunks.jsonl"

print("=" * 65)
print("CLOUDSENTINEL EMBEDDING OUTPUT VERIFICATION")
print("=" * 65)

# Load saved embeddings
embeddings = np.load(embedding_file)

# Load metadata
with metadata_file.open("r", encoding="utf-8") as file:
    metadata = [json.loads(line) for line in file if line.strip()]

# Load original chunks
with source_file.open("r", encoding="utf-8") as file:
    original = [json.loads(line) for line in file if line.strip()]

# Load manifest
with manifest_file.open("r", encoding="utf-8") as file:
    manifest = json.load(file)

print("\nFILE VERIFICATION")
for path in [embedding_file, metadata_file, manifest_file]:
    print(f"{path.name}: {'EXISTS' if path.exists() else 'MISSING'}")

print("\nDATA VERIFICATION")
print("Embedding shape:", embeddings.shape)
print("Embedding dtype:", embeddings.dtype)
print("Metadata records:", len(metadata))
print("Original chunks:", len(original))
print("Manifest embedding count:", manifest["embedding_count"])

assert embeddings.shape == (4648, 384)
assert embeddings.dtype == np.float32
assert len(metadata) == len(embeddings) == len(original)
assert manifest["embedding_count"] == len(embeddings)

print("Record count alignment: PASS")

# Verify chunk ID order
original_ids = [item["chunk_id"] for item in original]
metadata_ids = [item["chunk_id"] for item in metadata]

assert original_ids == metadata_ids
assert len(metadata_ids) == len(set(metadata_ids))

print("Chunk ID and row alignment: PASS")

# Verify source and page references
for source, saved in zip(original, metadata):
    assert source["source_file"] == saved["source_file"]
    assert source["page_number"] == saved["page_number"]
    assert source["text"] == saved["text"]

print("Source document references: PASS")
print("Page references: PASS")
print("Chunk text preservation: PASS")

# Verify numerical values
assert np.isfinite(embeddings).all()

norms = np.linalg.norm(embeddings, axis=1)

assert np.allclose(norms, 1.0, atol=1e-5)

print("Finite numerical values: PASS")
print("Normalized embeddings: PASS")

print("\nMANIFEST VERIFICATION")
print("Model:", manifest["model_name"])
print("Dimensions:", manifest["embedding_dimension"])
print("Normalized:", manifest["normalized"])
print("Device:", manifest["device"])

assert manifest["model_name"] == "sentence-transformers/all-MiniLM-L6-v2"
assert manifest["embedding_dimension"] == 384
assert manifest["normalized"] is True

print("\n" + "=" * 65)
print("OVERALL STATUS: PASS")
print("All 4,648 embeddings match their original chunk metadata.")
print("=" * 65)
