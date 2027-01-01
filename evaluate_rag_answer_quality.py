import json
import re
import traceback
from datetime import datetime, timezone
from pathlib import Path

from knowledge_base.retrieval import CloudSentinelRetriever
from knowledge_base.llm_integration import CloudSentinelRAGAssistant

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)
REPORT_PATH = REPORT_DIR / "rag_answer_quality_evaluation_revised_report.json"

retrieval_tests = [
    {
        "id": "RAG-01",
        "query": "Google Cloud Storage bucket public access prevention",
        "expected_source": "CIS_Google_Cloud_Platform_Foundation_Benchmark_v5.0.1.txt",
        "keywords": ["public", "bucket"],
    },
    {
        "id": "RAG-02",
        "query": "service account least privilege grant only required IAM roles permissions",
        "expected_source": "CIS_Google_Cloud_Platform_Foundation_Benchmark_v5.0.1.txt",
        "keywords": ["service account", "role", "permission"],
    },
    {
        "id": "RAG-03",
        "query": "NIST generative AI prompt injection risks and mitigations",
        "expected_source": "NIST_AI_100-2_E2025_Adversarial_Machine_Learning.txt",
        "keywords": ["prompt injection"],
    },
    {
        "id": "RAG-04",
        "query": "Google Cloud firewall unrestricted SSH RDP ingress port 22 port 3389",
        "expected_source": "CIS_Google_Cloud_Platform_Foundation_Benchmark_v5.0.1.txt",
        "keywords": ["3389", "3389"],
    },
]

generation_tests = [
    {
        "id": "GEN-01",
        "question": (
            "Explain why a Google Cloud Storage bucket should not be "
            "publicly accessible. Use only the retrieved evidence."
        ),
        "retrieval_query": "Google Cloud Storage bucket public access prevention",
    },
    {
        "id": "GEN-02",
        "question": (
            "Explain prompt injection in generative AI and describe "
            "the relevant security concerns using the retrieved evidence."
        ),
        "retrieval_query": "NIST generative AI prompt injection risks and mitigations",
    },
    {
        "id": "GEN-03",
        "question": (
            "Explain the security exposure created by allowing SSH and "
            "RDP ingress from unrestricted IPv4 sources. State what "
            "cannot be established from firewall-rule evidence alone."
        ),
        "retrieval_query": (
            "Google Cloud firewall unrestricted SSH RDP ingress "
            "port 22 port 3389"
        ),
    },
]


def contains_keyword(text, keyword):
    return keyword.lower() in text.lower()


def main():
    report = {
        "evaluation": "CloudSentinel AI RAG answer quality and grounding",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "execution": {
            "retrieval_tests": [],
            "generation_tests": [],
            "no_evidence_test": {},
        },
        "summary": {},
        "limitations": [
            "Retrieval relevance is assessed using expected source and keywords; "
            "this is a practical test, not a human expert relevance judgment.",
            "Presence of source metadata does not prove every generated claim "
            "is supported by the cited text.",
            "Citation-name or page-number presence is a basic citation check, "
            "not proof of citation correctness.",
            "A small number of questions cannot establish general model accuracy "
            "or absence of hallucinations.",
            "All generation calls use the locally configured Ollama model."
        ],
    }

    print("=" * 65)
    print("CLOUDSENTINEL AI - PHASE 8.14 EVALUATION")
    print("=" * 65)

    # Part 1: Retrieval evaluation
    print("\n[1/3] RETRIEVAL QUALITY TESTS")
    retriever = CloudSentinelRetriever()
    retrieval_passed = 0

    for test in retrieval_tests:
        print(f"\n{test['id']}: {test['query']}")
        try:
            results = retriever.search(test["query"], top_k=3)
            source_match = any(
                test["expected_source"] in str(x.get("source_file", ""))
                for x in results
            )
            combined_text = " ".join(
                str(x.get("document", "")) for x in results
            )
            keyword_matches = [
                word for word in test["keywords"]
                if contains_keyword(combined_text, word)
            ]

            metadata_valid = bool(results) and all(
                x.get("source_file")
                and x.get("page_number") is not None
                and x.get("citation")
                for x in results
            )

            passed = bool(results) and source_match and metadata_valid
            if passed:
                retrieval_passed += 1

            item = {
                "id": test["id"],
                "query": test["query"],
                "result_count": len(results),
                "expected_source": test["expected_source"],
                "expected_source_found": source_match,
                "keyword_matches": keyword_matches,
                "metadata_valid": metadata_valid,
                "status": "PASS" if passed else "REVIEW",
                "results": [
                    {
                        "source_file": x.get("source_file"),
                        "page_number": x.get("page_number"),
                        "citation": x.get("citation"),
                        "distance": x.get("distance"),
                        "chunk_id": x.get("chunk_id"),
                        "document_preview": str(
                            x.get("document", "")
                        )[:500],
                    }
                    for x in results
                ],
            }
            report["execution"]["retrieval_tests"].append(item)

            print("  Retrieved:", len(results))
            print("  Expected source found:", source_match)
            print("  Keyword matches:", keyword_matches)
            print("  Metadata valid:", metadata_valid)
            print("  Status:", item["status"])

        except Exception as error:
            report["execution"]["retrieval_tests"].append({
                "id": test["id"],
                "query": test["query"],
                "status": "ERROR",
                "error": str(error),
            })
            print("  ERROR:", error)

    # Part 2: Local Ollama answer generation
    print("\n[2/3] LOCAL ANSWER-GENERATION TESTS")
    print("Using Ollama locally; no external LLM API calls.")

    assistant = CloudSentinelRAGAssistant(timeout=300, num_predict=500)
    generation_passed = 0

    for test in generation_tests:
        print(f"\n{test['id']}: {test['question']}")
        try:
            result = assistant.answer(
                question=test["question"],
                top_k=3,
                retrieval_query=test["retrieval_query"],
            )

            answer = result.get("answer", "")
            sources = result.get("sources", [])
            status = result.get("generation_status")

            source_names = [
                str(source.get("source_file", ""))
                for source in sources
            ]
            page_numbers = [
                str(source.get("page_number", ""))
                for source in sources
            ]

            # Basic checks only; these do not prove semantic grounding.
            answer_has_text = bool(answer.strip())
            source_metadata_valid = bool(sources) and all(
                source.get("source_file")
                and source.get("page_number") is not None
                and source.get("citation")
                for source in sources
            )
            answer_has_source_reference = any(
                name in answer for name in source_names if name
            )
            answer_has_page_reference = any(
                re.search(r"\b" + re.escape(page) + r"\b", answer)
                for page in page_numbers if page
            )

            passed = (
                status == "GENERATED"
                and answer_has_text
                and source_metadata_valid
            )
            if passed:
                generation_passed += 1

            item = {
                "id": test["id"],
                "question": test["question"],
                "retrieval_query": test["retrieval_query"],
                "model": result.get("model"),
                "generation_status": status,
                "answer_nonempty": answer_has_text,
                "source_count": len(sources),
                "source_metadata_valid": source_metadata_valid,
                "answer_mentions_source_filename": answer_has_source_reference,
                "answer_mentions_retrieved_page_number": answer_has_page_reference,
                "basic_generation_checks": "PASS" if passed else "REVIEW",
                "answer": answer,
                "sources": sources,
            }

            report["execution"]["generation_tests"].append(item)
            print("  Model:", result.get("model"))
            print("  Generation status:", status)
            print("  Source count:", len(sources))
            print("  Source metadata valid:", source_metadata_valid)
            print("  Answer mentions source filename:", answer_has_source_reference)
            print("  Answer mentions page number:", answer_has_page_reference)
            print("  Basic checks:", item["basic_generation_checks"])
            print("\n  ANSWER PREVIEW:")
            print(answer[:900])

        except Exception as error:
            report["execution"]["generation_tests"].append({
                "id": test["id"],
                "status": "ERROR",
                "error": str(error),
                "traceback": traceback.format_exc(),
            })
            print("  GENERATION ERROR:", error)

    # Part 3: Controlled no-evidence behavior
    print("\n[3/3] NO-EVIDENCE HANDLING TEST")

    class EmptyRetriever:
        def search(self, query, top_k=5, source_type=None,
                   source_file=None, max_distance=None):
            return []

    try:
        no_evidence_assistant = CloudSentinelRAGAssistant()
        no_evidence_assistant.retriever = EmptyRetriever()

        result = no_evidence_assistant.answer(
            "Explain a hypothetical security control with no supplied evidence."
        )

        passed = (
            result.get("generation_status") == "NO_EVIDENCE"
            and result.get("sources") == []
            and "No relevant security guidance was retrieved."
            in result.get("answer", "")
        )

        report["execution"]["no_evidence_test"] = {
            "status": "PASS" if passed else "FAIL",
            "generation_status": result.get("generation_status"),
            "sources": result.get("sources"),
            "answer": result.get("answer"),
            "expected_behavior": (
                "Return an evidence-insufficient response without "
                "calling Ollama."
            ),
        }
        print("  Generation status:", result.get("generation_status"))
        print("  Sources:", len(result.get("sources", [])))
        print("  Status:", "PASS" if passed else "FAIL")

    except Exception as error:
        report["execution"]["no_evidence_test"] = {
            "status": "ERROR",
            "error": str(error),
        }
        print("  ERROR:", error)

    # Final summary
    retrieval_total = len(retrieval_tests)
    generation_total = len(generation_tests)
    no_evidence_passed = (
        report["execution"]["no_evidence_test"].get("status") == "PASS"
    )

    report["summary"] = {
        "retrieval_tests_passed": retrieval_passed,
        "retrieval_tests_total": retrieval_total,
        "generation_tests_passed": generation_passed,
        "generation_tests_total": generation_total,
        "no_evidence_test": (
            "PASS" if no_evidence_passed else "FAIL"
        ),
        "total_checks_passed": (
            retrieval_passed + generation_passed
            + int(no_evidence_passed)
        ),
        "total_checks": (
            retrieval_total + generation_total + 1
        ),
    }

    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("\n" + "=" * 65)
    print("PHASE 8.14 EVALUATION SUMMARY")
    print("=" * 65)
    print(
        f"Retrieval: {retrieval_passed}/{retrieval_total} passed"
    )
    print(
        f"Generation: {generation_passed}/{generation_total} passed"
    )
    print(
        "No-evidence handling:",
        "PASS" if no_evidence_passed else "FAIL",
    )
    print(
        "Total basic checks:",
        f"{report['summary']['total_checks_passed']}/"
        f"{report['summary']['total_checks']}",
    )
    print("\nReport:", REPORT_PATH)


if __name__ == "__main__":
    main()
