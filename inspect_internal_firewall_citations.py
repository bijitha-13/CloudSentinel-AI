from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

queries = [
    "default-allow-internal allows ingress connections for all protocols and ports among instances in the network",
    "default network automatically generates insecure firewall rules default-allow-internal",
    "all protocols and ports among instances in the network"
]

for query in queries:
    print("\n" + "=" * 75)
    print("QUERY:", query)
    print("=" * 75)

    results = retriever.search(
        query=query,
        top_k=50,
        source_type="CIS Google Cloud Benchmark"
    )

    matches = [
        result for result in results
        if "default-allow-internal" in result["document"].lower()
        or (
            "all protocols" in result["document"].lower()
            and "among instances" in result["document"].lower()
        )
    ]

    print("Matching passages:", len(matches))

    for result in matches:
        print("-" * 65)
        print("Page:", result["page_number"])
        print("Distance:", round(result["distance"], 4))
        print("Citation:", result["citation"])
        print(result["document"][:1200])
