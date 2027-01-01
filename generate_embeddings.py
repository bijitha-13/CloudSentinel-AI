import json
from pathlib import Path
from datetime import datetime, timezone

import numpy as np
from sentence_transformers import SentenceTransformer

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"

INPUT_FILE = Path("knowledge_base/processed/chunks/all_chunks.jsonl")
OUTPUT_DIR = Path("knowledge_base/processed/embeddings")

BATCH_SIZE = 32
EXPECTED_DIMENSION = 384

print("=" * 70)
print("CLOUDSENTINEL AI - DOCUMENT EMBEDDING GENERATION")
print("=" * 70)

# 1. Check input
if not INPUT_FILE.exists():
    raise FileNotFoundError(f"Chunk file not found: {INPUT_FILE}")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# 2. Load chunks
print("\nLoading document chunks...")

chunks = []

with INPUT_FILE.open("r", encoding="utf-8") as file:
    for line_number, line in enumerate(file, start=1):
        if not line.strip():
            continue

        chunk = json.loads(line)

        required_fields = [
            "chunk_id",
            "source_file",
            "page_number",
            "text"
        ]

        missing = [
            field for field in required_fields
            if field not in chunk
        ]

        if missing:
            raise ValueError(
                f"Line {line_number} is missing fields: {missing}"
            )

        if not isinstance(chunk["text"], str) or not chunk["text"].strip():
            raise ValueError(
                f"Empty chunk text at line {line_number}"
            )

        chunks.append(chunk)

print("Chunks loaded:", len(chunks))

if not chunks:
    raise ValueError("No chunks found.")

chunk_ids = [chunk["chunk_id"] for chunk in chunks]

if len(chunk_ids) != len(set(chunk_ids)):
    raise ValueError("Duplicate chunk IDs detected.")

print("Unique chunk IDs: PASS")

# 3. Load embedding model
print("\nLoading embedding model:", MODEL_NAME)

model = SentenceTransformer(
    MODEL_NAME,
    device="cpu"
)

dimension = model.get_embedding_dimension()

print("Embedding dimension:", dimension)
print("Maximum sequence length:", model.max_seq_length)
print("Device: CPU")
print("Batch size:", BATCH_SIZE)

if dimension != EXPECTED_DIMENSION:
    raise ValueError(
        f"Unexpected embedding dimension: {dimension}"
    )

# 4. Generate embeddings
print("\nGenerating embeddings for all chunks...")

texts = [chunk["text"] for chunk in chunks]

embeddings = model.encode(
    texts,
    batch_size=BATCH_SIZE,
    convert_to_numpy=True,
    normalize_embeddings=True,
    show_progress_bar=True
)

embeddings = np.asarray(embeddings, dtype=np.float32)

# 5. Validate embeddings
print("\nValidating generated embeddings...")

assert embeddings.shape == (
    len(chunks),
    EXPECTED_DIMENSION
), f"Unexpected shape: {embeddings.shape}"

assert np.isfinite(embeddings).all(), "Non-finite values detected."

norms = np.linalg.norm(embeddings, axis=1)

assert np.allclose(
    norms,
    1.0,
    atol=1e-5
), "Some embeddings are not normalized."

print("Embedding count: PASS")
print("Embedding dimensions: PASS")
print("Finite values: PASS")
print("Normalized vectors: PASS")

# 6. Save embedding matrix
embedding_file = OUTPUT_DIR / "chunk_embeddings.npy"

np.save(embedding_file, embeddings)

print("\nSaved embedding matrix:", embedding_file)

# 7. Save aligned metadata, including source text
metadata_file = OUTPUT_DIR / "chunk_metadata.jsonl"

with metadata_file.open("w", encoding="utf-8") as file:
    for chunk in chunks:
        metadata = {
            "chunk_id": chunk["chunk_id"],
            "source_file": chunk["source_file"],
            "source_type": chunk.get("source_type"),
            "page_number": chunk["page_number"],
            "chunk_index_on_page": chunk.get("chunk_index_on_page"),
            "character_count": chunk.get("character_count"),
            "text": chunk["text"]
        }

        file.write(
            json.dumps(metadata, ensure_ascii=False) + "\n"
        )

print("Saved chunk metadata:", metadata_file)

# 8. Save manifest
manifest = {
    "project": "CloudSentinel AI",
    "model_name": MODEL_NAME,
    "embedding_dimension": dimension,
    "embedding_count": len(chunks),
    "data_type": str(embeddings.dtype),
    "normalized": True,
    "batch_size": BATCH_SIZE,
    "device": "cpu",
    "input_file": str(INPUT_FILE),
    "embedding_file": str(embedding_file),
    "metadata_file": str(metadata_file),
    "generated_at_utc": datetime.now(timezone.utc).isoformat()
}

manifest_file = OUTPUT_DIR / "embedding_manifest.json"

with manifest_file.open("w", encoding="utf-8") as file:
    json.dump(manifest, file, indent=4)

print("Saved manifest:", manifest_file)

# 9. Final summary
print("\n" + "=" * 70)
print("EMBEDDING GENERATION SUMMARY")
print("=" * 70)

print("Total chunks:", len(chunks))
print("Embedding matrix shape:", embeddings.shape)
print("Embedding data type:", embeddings.dtype)
print("Minimum vector norm:", float(norms.min()))
print("Maximum vector norm:", float(norms.max()))

print("\nVALIDATION: PASS")
print("All chunks have corresponding normalized embeddings.")

print("=" * 70)
