from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

queries = [
    "default-allow-icmp allows ingress ICMP traffic from any source to any instance in the network",
    "ICMP traffic from any source automatically created default VPC firewall rules Google Cloud",
    "CIS section 3.1 default network default-allow-icmp firewall rule"
]

for query in queries:
    print("\n" + "=" * 75)
    print("QUERY:", query)
    print("=" * 75)

    results = retriever.search(
        query=query,
        top_k=10,
        source_type="CIS Google Cloud Benchmark"
    )

    for result in results:
        print("-" * 65)
        print("Page:", result["page_number"])
        print("Distance:", round(result["distance"], 4))
        print("Citation:", result["citation"])
        print("Passage:")
        print(result["document"][:1200])
