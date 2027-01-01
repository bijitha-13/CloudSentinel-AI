from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

query = (
    "What is the principle of least privilege, "
    "and how should access be restricted?"
)

document = "NIST_SP_800-53_Rev5.txt"

results = retriever.search(
    query=query,
    top_k=5,
    source_file=document
)

print("=" * 70)
print("INDIVIDUAL DOCUMENT FILTER TEST")
print("=" * 70)

if not results:
    raise RuntimeError("No results returned.")

for rank, result in enumerate(results, start=1):
    if result["source_file"] != document:
        raise AssertionError(
            f"Unexpected document: {result['source_file']}"
        )

    print(f"\nResult {rank}")
    print("Document:", result["source_file"])
    print("Page:", result["page_number"])
    print("Distance:", round(result["distance"], 4))
    print("Chunk ID:", result["chunk_id"])
    print("Text:", result["document"][:350].replace("\n", " "))

print("\nINDIVIDUAL DOCUMENT FILTER: PASS")
print("=" * 70)
