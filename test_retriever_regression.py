from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

query = "What is the principle of least privilege?"

print("=" * 70)
print("CLOUDSENTINEL RETRIEVER REGRESSION TEST")
print("=" * 70)

# Test 1: Exact document filter
document_results = retriever.search(
    query=query,
    top_k=5,
    source_file="NIST_SP_800-53_Rev5.txt"
)

assert document_results, "Document filter returned no results."

assert all(
    result["source_file"] == "NIST_SP_800-53_Rev5.txt"
    for result in document_results
)

print("TEST 1: Exact document filtering: PASS")

# Test 2: Combined source type and document filter
combined_results = retriever.search(
    query=query,
    top_k=5,
    source_type="NIST security guidance",
    source_file="NIST_SP_800-53_Rev5.txt"
)

assert combined_results, "Combined filtering returned no results."

assert all(
    result["source_type"] == "NIST security guidance"
    and result["source_file"] == "NIST_SP_800-53_Rev5.txt"
    for result in combined_results
)

print("TEST 2: Combined source filtering: PASS")

# Test 3: Citation fields
for result in combined_results:
    assert result["citation"], "Citation is missing."
    assert result["page_number"] is not None
    assert result["chunk_id"]

print("TEST 3: Citation metadata: PASS")

# Test 4: Distance ordering
distances = [result["distance"] for result in combined_results]

assert distances == sorted(distances), (
    "Results are not ordered by increasing distance."
)

print("TEST 4: Distance ordering: PASS")

# Test 5: Invalid inputs
invalid_inputs = [
    {"query": ""},
    {"query": query, "top_k": 0},
    {"query": query, "top_k": True},
    {"query": query, "max_distance": -0.1},
    {"query": query, "max_distance": float("nan")},
    {"query": query, "source_type": ""}
]

for arguments in invalid_inputs:
    try:
        retriever.search(**arguments)
        raise AssertionError(
            f"Invalid input was accepted: {arguments}"
        )
    except ValueError:
        pass

print("TEST 5: Invalid input handling: PASS")

print("\n" + "=" * 70)
print("ALL RETRIEVER REGRESSION TESTS PASSED")
print("=" * 70)
