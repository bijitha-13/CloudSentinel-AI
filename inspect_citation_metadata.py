from collections import Counter
from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

results = retriever.search(
    query="Google Cloud firewall default network ingress rules",
    top_k=20
)

print("\nSOURCE TYPES:")
print(Counter(item["source_type"] for item in results))

print("\nSOURCE FILES:")
print(Counter(item["source_file"] for item in results))

print("\nRETRIEVED PASSAGES:")
for item in results:
    print("-" * 65)
    print("Source:", item["source_file"])
    print("Type:", item["source_type"])
    print("Page:", item["page_number"])
    print("Distance:", round(item["distance"], 4))
    print("Text:", item["document"][:300].replace("\n", " "))
