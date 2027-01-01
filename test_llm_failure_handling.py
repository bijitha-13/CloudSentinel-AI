from knowledge_base.llm_integration import CloudSentinelRAGAssistant

assistant = CloudSentinelRAGAssistant()

print("TEST 1: Empty question")

try:
    assistant.answer("")
    raise AssertionError("Empty question was accepted.")
except ValueError:
    print("PASS: Empty question rejected.")

print("\nTEST 2: Invalid top_k")

try:
    assistant.answer("Explain IAM", top_k=0)
    raise AssertionError("Invalid top_k was accepted.")
except ValueError:
    print("PASS: Invalid top_k rejected.")

print("\nTEST 3: No evidence handling")

original_search = assistant.retriever.search

try:
    assistant.retriever.search = lambda **kwargs: []

    result = assistant.answer(
        "Explain an unknown security topic."
    )

    assert result["sources"] == []
    assert "No relevant security guidance" in result["answer"]

    print("PASS: No-evidence response returned.")
finally:
    assistant.retriever.search = original_search

print("\nFAILURE HANDLING VALIDATION: PASS")
