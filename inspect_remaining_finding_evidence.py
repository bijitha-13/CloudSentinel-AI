from knowledge_base.retrieval import CloudSentinelRetriever

retriever = CloudSentinelRetriever()

queries = [
    (
        "FIREWALL_ICMP",
        "Google Cloud VPC firewall ingress ICMP traffic "
        "0.0.0.0/0 unrestricted ICMP security guidance"
    ),
    (
        "FIREWALL_INTERNAL",
        "Google Cloud VPC internal firewall rules "
        "10.128.0.0/9 all TCP UDP ports restrict protocols "
        "ports least privilege"
    ),
    (
        "IAM_TOKEN_CREATOR",
        "Google Cloud IAM Service Account Token Creator "
        "roles/iam.serviceAccountTokenCreator impersonation "
        "privileged permissions least privilege"
    ),
    (
        "IAM_POLICY_AUDIT",
        "Google Cloud IAM policy changes SetIamPolicy "
        "audit logs administrative activity verify authorized "
        "policy modifications"
    ),
    (
        "FIREWALL_LOGGING",
        "Google Cloud VPC firewall rule logging "
        "security monitoring visibility logging enabled"
    )
]

for category, query in queries:

    print("\n" + "=" * 80)
    print("CATEGORY:", category)

    results = retriever.search(
        query=query,
        top_k=4
    )

    for index, result in enumerate(results, start=1):
        print("\nRESULT:", index)
        print("SOURCE:", result["citation"])
        print("DISTANCE:", round(result["distance"], 4))
        print("TEXT:")
        print(result["document"][:1800])

    print("\nRESULT COUNT:", len(results))

print("\nCATEGORY EVIDENCE INSPECTION COMPLETED")
