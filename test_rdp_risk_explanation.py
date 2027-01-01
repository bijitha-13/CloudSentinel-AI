from knowledge_base.llm_integration import CloudSentinelRAGAssistant

assistant = CloudSentinelRAGAssistant(
    timeout=300,
    num_predict=300
)

question = """
Explain the existing RDP firewall finding.
The rule is named default-allow-rdp.
The observed evidence is source range 0.0.0.0/0 and TCP port 3389.

Explain the network exposure, potential impact, and relevant CIS
guidance. Do not assume a VM is affected or that a compromise
has occurred.
"""

retrieval_query = (
    "Google Cloud VPC firewall ingress RDP "
    "TCP port 3389 source range 0.0.0.0/0 "
    "restrict RDP access from internet CIS recommendation 3.7"
)

response = assistant.answer(
    question=question,
    top_k=5,
    retrieval_query=retrieval_query
)

print("\nSTATUS:", response["generation_status"])
print("\nEXPLANATION:")
print(response["answer"])

print("\nSOURCES:")
for source in response["sources"]:
    print(source["citation"], "| distance:", source["distance"])

print("\nRDP EXPLANATION TEST COMPLETED")
