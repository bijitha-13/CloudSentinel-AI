import torch
import numpy as np
from sentence_transformers import SentenceTransformer

MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"

print("=" * 65)
print("CLOUDSENTINEL EMBEDDING MODEL TEST")
print("=" * 65)

print("\nLoading model:", MODEL_NAME)
print("Device: CPU")

model = SentenceTransformer(
    MODEL_NAME,
    device="cpu"
)

print("\nMODEL INFORMATION")
print("Model:", MODEL_NAME)
print("Embedding dimension:", model.get_sentence_embedding_dimension())
print("Maximum sequence length:", model.max_seq_length)

sample_texts = [
    "Google Cloud storage buckets should enforce uniform bucket-level access.",
    "NIST AI Risk Management Framework provides guidance for managing AI risks."
]

print("\nGenerating sample embeddings...")

embeddings = model.encode(
    sample_texts,
    convert_to_numpy=True,
    normalize_embeddings=True,
    show_progress_bar=True
)

print("\nEMBEDDING RESULTS")
print("Embedding shape:", embeddings.shape)
print("Data type:", embeddings.dtype)
print("First vector dimensions:", embeddings[0][:10])
print("First vector norm:", np.linalg.norm(embeddings[0]))

assert embeddings.shape == (2, 384)
assert np.isfinite(embeddings).all()
assert np.allclose(np.linalg.norm(embeddings, axis=1), 1.0, atol=1e-5)

print("\nVALIDATION: PASS")
print("Model successfully generated two normalized embeddings.")

print("=" * 65)
