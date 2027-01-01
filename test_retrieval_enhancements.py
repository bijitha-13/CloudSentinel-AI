from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

query = "How can Google Cloud storage buckets be secured against public access?"

print("\nTEST 1: Normal retrieval (no distance threshold)")

normal_results = retriever.search(
    query=query,
    top_k=5
)

if not normal_results:
    raise AssertionError("Normal retrieval returned no results.")

print("Results:", len(normal_results))

print("\nTEST 2: Retrieval with maximum distance 0.30")

filtered_results = retriever.search(
    query=query,
    top_k=5,
    max_distance=0.30
)

for result in filtered_results:
    if result["distance"] > 0.30:
        raise AssertionError("A result exceeded the distance limit.")

    print(
        "Distance:", round(result["distance"], 4),
        "| Citation:", result["citation"]
    )

print("Results retained:", len(filtered_results))

print("\nTEST 3: Combined source and distance filtering")

cis_results = retriever.search(
    query=query,
    top_k=5,
    source_type="CIS Google Cloud Benchmark",
    max_distance=0.40
)

for result in cis_results:
    if result["source_type"] != "CIS Google Cloud Benchmark":
        raise AssertionError("Incorrect source type.")

    if result["distance"] > 0.40:
        raise AssertionError("Distance limit violated.")

print("CIS results retained:", len(cis_results))

print("\nTEST 4: Invalid threshold validation")

try:
    retriever.search(query=query, max_distance=-0.1)
    raise AssertionError("Negative threshold was incorrectly accepted.")
except ValueError:
    print("Negative threshold correctly rejected.")

print("\n" + "=" * 65)
print("RETRIEVAL ENHANCEMENT VALIDATION: PASS")
print("=" * 65)
