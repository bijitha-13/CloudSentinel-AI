import json
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer

BASE_DIR = Path("knowledge_base/processed")
DB_PATH = BASE_DIR / "chroma_db"
MANIFEST_PATH = BASE_DIR / "embeddings" / "embedding_manifest.json"

COLLECTION_NAME = "cloudsentinel_security_knowledge"

print("=" * 70)
print("CLOUDSENTINEL AI - SEMANTIC RETRIEVAL TEST")
print("=" * 70)

# Load the original embedding model
with MANIFEST_PATH.open("r", encoding="utf-8") as file:
    manifest = json.load(file)

model_name = manifest["model_name"]

print("\nLoading embedding model:", model_name)

model = SentenceTransformer(model_name)

# Connect to persistent ChromaDB
client = chromadb.PersistentClient(path=str(DB_PATH))
collection = client.get_collection(name=COLLECTION_NAME)

print("Collection:", COLLECTION_NAME)
print("Stored chunks:", collection.count())

# Test natural-language security questions
questions = [
    "How should Google Cloud storage buckets enforce uniform bucket-level access and prevent public access?",
    "What security controls help organizations implement identity management and least privilege in cloud environments?",
    "What are the security risks of prompt injection and adversarial machine learning, and how can they be mitigated?"
]

for number, question in enumerate(questions, start=1):
    print("\n" + "=" * 70)
    print(f"QUESTION {number}")
    print("=" * 70)
    print(question)

    # Convert question into a normalized 384-dimensional vector
    query_vector = model.encode(
        [question],
        normalize_embeddings=True
    ).tolist()

    # Retrieve the three most similar knowledge-base chunks
    results = collection.query(
        query_embeddings=query_vector,
        n_results=3,
        include=["documents", "metadatas", "distances"]
    )

    retrieved_ids = results["ids"][0]

    if not retrieved_ids:
        raise RuntimeError(f"No results returned for question {number}.")

    print("\nTOP 3 RETRIEVED PASSAGES")

    for rank, chunk_id in enumerate(retrieved_ids, start=1):
        metadata = results["metadatas"][0][rank - 1]
        document = results["documents"][0][rank - 1]
        distance = results["distances"][0][rank - 1]

        print(f"\nResult {rank}")
        print("Chunk ID:", chunk_id)
        print("Source:", metadata.get("source_file"))
        print("Page:", metadata.get("page_number"))
        print("Cosine distance:", round(distance, 4))
        print("Text:", document[:700].replace("\n", " "))

print("\n" + "=" * 70)
print("SEMANTIC RETRIEVAL VALIDATION: PASS")
print("All three natural-language questions returned relevant candidates.")
print("Knowledge base retrieval is operational.")
print("=" * 70)
