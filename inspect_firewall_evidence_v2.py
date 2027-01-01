from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

queries = [
    (
        "ICMP_EXPOSURE",
        "NIST security guidance network boundary protection "
        "unrestricted inbound ICMP traffic firewall rules "
        "network access control"
    ),
    (
        "INTERNAL_FIREWALL",
        "NIST security guidance network segmentation "
        "internal network traffic access control "
        "restrict unnecessary ports protocols firewall"
    ),
    (
        "FIREWALL_TRAFFIC_LOGGING",
        "Google Cloud VPC firewall rules logging "
        "log packets allowed denied traffic "
        "firewall rule logging visibility"
    )
]

for category, query in queries:
    print("\n" + "=" * 80)
    print("CATEGORY:", category)

    results = retriever.search(query=query, top_k=5)

    for index, result in enumerate(results, start=1):
        print("\nRESULT:", index)
        print("SOURCE:", result["citation"])
        print("DISTANCE:", round(result["distance"], 4))
        print("TEXT:")
        print(result["document"][:1400])

    print("\nRESULT COUNT:", len(results))

print("\nTARGETED FIREWALL EVIDENCE REVIEW COMPLETED")
