from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

query = (
    "Google Cloud VPC firewall ingress rules allowing SSH "
    "TCP port 22 from 0.0.0.0/0 unrestricted administrative access "
    "restrict source IP ranges"
)

results = retriever.search(query=query, top_k=8)

print("\nRETRIEVED FIREWALL SECURITY GUIDANCE")
print("=" * 70)

for index, result in enumerate(results, start=1):
    print(f"\nRANK: {index}")
    print("SOURCE:", result.get("citation"))
    print("DISTANCE:", result.get("distance"))
    print("TEXT:")
    print(result.get("document"))
    print("-" * 70)
