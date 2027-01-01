from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

test_queries = [
    "How do I prevent public access to Google Cloud Storage buckets?",
    "How should IAM permissions follow the principle of least privilege?",
    "How can organizations detect and mitigate prompt injection attacks?",
    "What logging and monitoring controls should be enabled in Google Cloud?",
    "How should organizations manage encryption keys and key rotation?"
]

print("=" * 80)
print("CLOUDSENTINEL RETRIEVAL RELEVANCE EVALUATION")
print("=" * 80)

for query in test_queries:
    print("\nQUESTION:", query)

    results = retriever.search(query=query, top_k=5)

    if not results:
        print("NO RESULTS")
        continue

    for rank, result in enumerate(results, start=1):
        print(
            f"\nRank: {rank}"
            f"\nDistance: {result['distance']:.4f}"
            f"\nSource: {result['source_file']}"
            f"\nPage: {result['page_number']}"
            f"\nText: {result['document'][:250].replace(chr(10), ' ')}"
        )

print("\n" + "=" * 80)
print("EVALUATION COMPLETED")
print("=" * 80)
