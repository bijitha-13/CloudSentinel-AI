from knowledge_base.llm_integration import CloudSentinelRAGAssistant

assistant = CloudSentinelRAGAssistant()

question = (
    "How can Google Cloud storage buckets be protected "
    "against public access?"
)

result = assistant.answer(question, top_k=5)

print("\n" + "=" * 75)
print("CLOUDSENTINEL AI - RAG + LOCAL LLM TEST")
print("=" * 75)

print("\nQUESTION:")
print(result["question"])

print("\nGENERATED SECURITY EXPLANATION:")
print(result["answer"])

print("\nRETRIEVED SOURCES:")

for source in result["sources"]:
    print(
        f"- {source['citation']} "
        f"| Distance: {source['distance']:.4f}"
    )

print("\nMODEL:", result["model"])

assert result["answer"], "Generated answer is empty."
assert result["sources"], "No sources were returned."

print("\nRAG + LLM INTEGRATION TEST: PASS")
