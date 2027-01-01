from pathlib import Path

from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

query = (
    "How should cloud organizations enforce least privilege "
    "and protect sensitive resources?"
)

tests = [
    ("CIS Google Cloud Benchmark", "CIS Google Cloud Benchmark"),
    ("NIST security guidance", "NIST security guidance")
]

print("=" * 70)
print("CLOUDSENTINEL SOURCE FILTERING TEST")
print("=" * 70)

for label, source_type in tests:
    print(f"\nFILTER: {label}")

    results = retriever.search(
        query=query,
        top_k=5,
        source_type=source_type
    )

    if not results:
        raise RuntimeError(f"No results for filter: {source_type}")

    for rank, result in enumerate(results, start=1):
        actual_source = result["source_type"]

        if actual_source != source_type:
            raise AssertionError(
                f"Incorrect source returned: {actual_source}"
            )

        print(f"\nResult {rank}")
        print("Source type:", actual_source)
        print("Document:", result["source_file"])
        print("Page:", result["page_number"])
        print("Distance:", round(result["distance"], 4))
        print("Chunk ID:", result["chunk_id"])

    print(f"\n{label} FILTER: PASS")

print("\n" + "=" * 70)
print("SOURCE FILTERING VALIDATION: PASS")
print("=" * 70)
