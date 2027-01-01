import json
import math
from pathlib import Path

import chromadb
from sentence_transformers import SentenceTransformer


BASE_DIR = Path("knowledge_base/processed")
DB_PATH = BASE_DIR / "chroma_db"
MANIFEST_PATH = BASE_DIR / "embeddings" / "embedding_manifest.json"

COLLECTION_NAME = "cloudsentinel_security_knowledge"


class CloudSentinelRetriever:
    """Retrieve relevant CIS and NIST guidance from ChromaDB."""

    def __init__(self):
        if not MANIFEST_PATH.exists():
            raise FileNotFoundError(
                f"Embedding manifest not found: {MANIFEST_PATH}"
            )

        if not DB_PATH.exists():
            raise FileNotFoundError(
                f"ChromaDB database not found: {DB_PATH}"
            )

        with MANIFEST_PATH.open("r", encoding="utf-8") as file:
            manifest = json.load(file)

        self.model_name = manifest["model_name"]
        self.model = SentenceTransformer(self.model_name)

        self.client = chromadb.PersistentClient(
            path=str(DB_PATH)
        )

        self.collection = self.client.get_collection(
            name=COLLECTION_NAME
        )

        print("CloudSentinel retriever initialized.")
        print("Embedding model:", self.model_name)
        print("Knowledge-base chunks:", self.collection.count())

    def search(
        self,
        query,
        top_k=5,
        source_type=None,
        source_file=None,
        max_distance=None
    ):
        """
        Search the knowledge base using semantic similarity.

        max_distance:
            Optional maximum cosine distance.
            Lower distances indicate closer semantic matches.
            None disables distance filtering.
        """

        if not isinstance(query, str) or not query.strip():
            raise ValueError("Search query cannot be empty.")

        if not isinstance(top_k, int) or isinstance(top_k, bool):
            raise ValueError("top_k must be an integer.")

        if top_k < 1:
            raise ValueError("top_k must be at least 1.")

        if max_distance is not None:
            if (
                isinstance(max_distance, bool)
                or not isinstance(max_distance, (int, float))
                or not math.isfinite(max_distance)
                or max_distance < 0
            ):
                raise ValueError(
                    "max_distance must be a finite, non-negative number."
                )

        for name, value in (
            ("source_type", source_type),
            ("source_file", source_file)
        ):
            if value is not None and (
                not isinstance(value, str) or not value.strip()
            ):
                raise ValueError(
                    f"{name} must be a non-empty string when provided."
                )

        filters = []

        if source_type is not None:
            filters.append({"source_type": source_type})

        if source_file is not None:
            filters.append({"source_file": source_file})

        where = None

        if len(filters) == 1:
            where = filters[0]
        elif len(filters) > 1:
            where = {"$and": filters}

        query_embedding = self.model.encode(
            [query.strip()],
            normalize_embeddings=True
        ).tolist()

        collection_count = self.collection.count()

        if collection_count == 0:
            return []

        search_arguments = {
            "query_embeddings": query_embedding,
            "n_results": min(top_k, collection_count),
            "include": [
                "documents",
                "metadatas",
                "distances"
            ]
        }

        if where is not None:
            search_arguments["where"] = where

        results = self.collection.query(**search_arguments)

        retrieved = []

        for index, chunk_id in enumerate(results["ids"][0]):
            metadata = results["metadatas"][0][index]
            distance = float(results["distances"][0][index])

            # Reject results exceeding the optional distance limit.
            if (
                max_distance is not None
                and distance > max_distance
            ):
                continue

            source_file_value = metadata.get("source_file")
            page_number = metadata.get("page_number")

            citation = (
                f"{source_file_value}, page {page_number}"
                if source_file_value is not None
                and page_number is not None
                else source_file_value
            )

            retrieved.append({
                "chunk_id": chunk_id,
                "source_file": source_file_value,
                "source_type": metadata.get("source_type"),
                "page_number": page_number,
                "chunk_index_on_page": metadata.get(
                    "chunk_index_on_page"
                ),
                "distance": distance,
                "citation": citation,
                "document": results["documents"][0][index]
            })

        return retrieved


if __name__ == "__main__":
    retriever = CloudSentinelRetriever()

    question = (
        "How can Google Cloud storage buckets be secured "
        "against public access?"
    )

    results = retriever.search(question, top_k=5)

    print("\nSEARCH QUESTION")
    print(question)

    print("\nRETRIEVED SECURITY GUIDANCE")

    for rank, result in enumerate(results, start=1):
        print("\n" + "=" * 65)
        print("Rank:", rank)
        print("Chunk ID:", result["chunk_id"])
        print("Source:", result["source_file"])
        print("Page:", result["page_number"])
        print("Citation:", result["citation"])
        print("Cosine distance:", round(result["distance"], 4))
        print("Content:", result["document"][:800])

    print("\n" + "=" * 65)
    print("RETRIEVAL MODULE TEST COMPLETED")
