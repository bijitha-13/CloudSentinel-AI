from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

query = (
    "CIS Google Cloud Foundation Benchmark "
    "3.7 Ensure RDP access is restricted from internet "
    "TCP port 3389 source range 0.0.0.0/0 "
    "audit remediation rationale"
)

results = retriever.search(query=query, top_k=5)

for index, result in enumerate(results, start=1):
    print("\n" + "=" * 80)
    print("RESULT:", index)
    print("CITATION:", result["citation"])
    print("DISTANCE:", result["distance"])
    print("\nTEXT:\n")
    print(result["document"])

