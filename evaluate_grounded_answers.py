import json
import re
from pathlib import Path
from knowledge_base.retrieval import CloudSentinelRetriever

tests = [
    {
        "id": "GEN-01",
        "question": "Why should a Google Cloud Storage bucket not be publicly accessible?",
        "query": "Google Cloud Storage bucket anonymous public access permissions sensitive data",
        "limitations": [
            "Retrieved guidance alone does not establish whether a particular bucket is public.",
            "Actual bucket IAM and public access prevention settings must be inspected."
        ]
    },
    {
        "id": "GEN-02",
        "question": "Explain prompt injection and its security concerns.",
        "query": "NIST generative AI prompt injection untrusted input system prompt unintended behavior",
        "limitations": [
            "The retrieved passages do not establish that a particular attack occurred.",
            "Impacts not explicitly documented in the retrieved passages must not be asserted."
        ]
    },
    {
        "id": "GEN-03",
        "question": "Explain unrestricted SSH and RDP ingress exposure.",
        "query": "Google Cloud firewall SSH RDP 0.0.0.0/0 TCP 22 TCP 3389 ingress allow",
        "limitations": [
            "Firewall evidence alone does not establish VM existence or attachment.",
            "It does not establish listening services, end-to-end reachability, successful access, or compromise."
        ]
    }
]

retriever = CloudSentinelRetriever()
report = {
    "evaluation": "Phase 8.14 Extractive Grounding Evaluation",
    "method": "Verbatim excerpts from retrieved ChromaDB evidence",
    "external_llm_used": False,
    "tests": [],
    "summary": {}
}

print("=" * 75)
print("CLOUDSENTINEL - EXTRACTIVE GROUNDING EVALUATION")
print("=" * 75)

for test in tests:
    results = retriever.search(query=test["query"], top_k=3)
    entries = []

    print("\n" + "=" * 75)
    print(test["id"], "-", test["question"])
    print("=" * 75)

    for index, result in enumerate(results, 1):
        document = str(result.get("document") or "").strip()
        filename = result.get("source_file")
        page = result.get("page_number")
        citation = result.get("citation")

        valid = bool(document and filename and page and citation)

        excerpt = re.sub(r"\s+", " ", document)[:900]

        entry = {
            "source_file": filename,
            "page_number": page,
            "citation": citation,
            "distance": result.get("distance"),
            "excerpt": excerpt,
            "metadata_valid": valid,
            "verbatim_excerpt": bool(excerpt and excerpt in re.sub(r"\s+", " ", document))
        }
        entries.append(entry)

        print(f"\nEVIDENCE {index}")
        print("Citation:", citation)
        print("Distance:", result.get("distance"))
        print("Metadata valid:", valid)
        print("Excerpt:\n", excerpt)

    passed = bool(entries) and all(
        item["metadata_valid"] and item["verbatim_excerpt"]
        for item in entries
    )

    item = {
        "id": test["id"],
        "question": test["question"],
        "evidence_count": len(entries),
        "evidence": entries,
        "limitations": test["limitations"],
        "status": "PASS" if passed else "FAIL"
    }
    report["tests"].append(item)

    print("\nEvidence traceability:", item["status"])
    print("Evidence limitations:")
    for limitation in test["limitations"]:
        print("-", limitation)

report["summary"] = {
    "tests": len(report["tests"]),
    "passed": sum(x["status"] == "PASS" for x in report["tests"]),
    "failed": sum(x["status"] == "FAIL" for x in report["tests"]),
    "result": "PASS" if all(x["status"] == "PASS" for x in report["tests"]) else "REVIEW"
}

output = Path("reports/rag_grounding_evaluation_report.json")
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

print("\n" + "=" * 75)
print("GROUNDING EVALUATION SUMMARY")
print("=" * 75)
print(json.dumps(report["summary"], indent=2))
print("Report:", output.resolve())
