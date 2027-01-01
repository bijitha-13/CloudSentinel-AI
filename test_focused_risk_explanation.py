from knowledge_base.llm_integration import CloudSentinelRAGAssistant


assistant = CloudSentinelRAGAssistant(
    timeout=300,
    num_predict=350
)

question = """
Explain the existing SSH firewall finding.
The rule is named default-allow-ssh.
The observed evidence is source range 0.0.0.0/0 and TCP port 22.

Explain the network exposure, potential impact, and relevant
CIS guidance. Do not assume a VM is affected or that a compromise
has occurred.
"""

retrieval_query = (
    "Google Cloud VPC firewall ingress rules allowing SSH "
    "TCP port 22 from 0.0.0.0/0 unrestricted administrative access "
    "restrict source IP ranges CIS recommendation 3.6"
)

print("Starting focused SSH explanation test...")

response = assistant.answer(
    question=question,
    top_k=5,
    retrieval_query=retrieval_query
)

print("\nGENERATION STATUS:", response["generation_status"])
print("\nEXPLANATION:")
print(response["answer"])

print("\nRETRIEVED SOURCES:")
for source in response["sources"]:
    print(
        source["citation"],
        "| distance:",
        source["distance"]
    )

if response["generation_status"] != "GENERATED":
    raise RuntimeError("Explanation generation did not complete.")

print("\nFOCUSED RAG + LLM TEST: COMPLETED")
