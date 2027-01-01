import json
import re
from pathlib import Path
from knowledge_base.retrieval import CloudSentinelRetriever

TESTS = [
    {
        "id": "GEN-01",
        "question": "Why should a Google Cloud Storage bucket not be publicly accessible?",
        "query": "Google Cloud Storage bucket anonymous public access permissions sensitive data",
        "limitations": [
            "This guidance does not establish whether a specific bucket is publicly accessible.",
            "Inspect the actual bucket IAM policy and public access prevention settings."
        ]
    },
    {
        "id": "GEN-02",
        "question": "Explain prompt injection and its security concerns.",
        "query": "NIST generative AI prompt injection untrusted input system prompt unintended behavior",
        "limitations": [
            "These excerpts describe documented attack mechanisms and mitigations, not an observed attack.",
            "Impacts not explicitly established by the retrieved passages are not asserted."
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

def normalize(text):
    return re.sub(r"\s+", " ", str(text)).strip()

def make_citation(result, document):
    source = result.get("source_file") or "Unknown source"
    pdf_page = result.get("page_number")
    match = re.match(r"^\s*Page\s+(\d+)\b", document, re.IGNORECASE)

    if pdf_page is None:
        return source

    citation = f"{source}, PDF page {pdf_page}"

    if match:
        citation += f" (printed page {match.group(1)})"

    return citation

retriever = CloudSentinelRetriever()

report = {
    "evaluation": "CloudSentinel Phase 8.14 Grounded Answer Output",
    "answer_mode": "EXTRACTIVE",
    "external_llm_used": False,
    "tests": []
}

for test in TESTS:
    results = retriever.search(query=test["query"], top_k=3)
    evidence = []
    answer_parts = []

    for result in results:
        document = normalize(result.get("document", ""))
        source = result.get("source_file")
        page = result.get("page_number")

        if not document or not source or page is None:
            continue

        excerpt = document
        citation = make_citation(result, document)

        evidence_item = {
            "source_file": source,
            "pdf_page": page,
            "citation": citation,
            "distance": result.get("distance"),
            "excerpt": excerpt,
            "extraction_method": "VERBATIM"
        }

        evidence.append(evidence_item)
        answer_parts.append(f"[{citation}]\n{excerpt}")

    answer = (
        "Retrieved evidence:\n\n" + "\n\n---\n\n".join(answer_parts)
        if answer_parts else
        "No usable evidence was retrieved. No answer is provided."
    )

    status = "PASS" if evidence else "NO_EVIDENCE"

    report["tests"].append({
        "id": test["id"],
        "question": test["question"],
        "answer": answer,
        "answer_mode": "EXTRACTIVE" if evidence else "NO_EVIDENCE",
        "evidence_count": len(evidence),
        "evidence": evidence,
        "limitations": test["limitations"],
        "status": status
    })

    print("\n" + "=" * 75)
    print(test["id"], "-", test["question"])
    print("=" * 75)
    print(answer)
    print("\nEvidence limitations:")
    for limitation in test["limitations"]:
        print("-", limitation)
    print("\nStatus:", status)

report["summary"] = {
    "total": len(report["tests"]),
    "passed": sum(t["status"] == "PASS" for t in report["tests"]),
    "no_evidence": sum(t["status"] == "NO_EVIDENCE" for t in report["tests"]),
    "result": "PASS" if all(t["status"] == "PASS" for t in report["tests"]) else "REVIEW"
}

output = Path("reports/rag_grounded_answers_report.json")
output.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("\n" + "=" * 75)
print("GROUNDED ANSWER SUMMARY")
print(json.dumps(report["summary"], indent=2))
print("Report:", output.resolve())
