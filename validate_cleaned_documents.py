from pathlib import Path
import re
import json

SOURCE_DIR = Path("knowledge_base/processed/extracted")
CLEAN_DIR = Path("knowledge_base/processed/cleaned")
REPORT_DIR = Path("knowledge_base/processed/review")

REQUIRED_CONTENT = {
    "CIS_Google_Cloud_Platform_Foundation_Benchmark_v5.0.1.txt": [
        "From Google Cloud CLI",
        "From Google Cloud Console",
        "gcloud projects get-iam-policy PROJECT_ID",
        "Audit:",
        "Remediation:"
    ],
    "NIST_AI_100-1_AI_RMF.txt": [
        "Executive Summary",
        "GOVERN",
        "MAP",
        "MEASURE",
        "MANAGE"
    ],
    "NIST_AI_100-2_E2025_Adversarial_Machine_Learning.txt": [
        "Adversarial Machine Learning",
        "Data Poisoning",
        "Indirect Prompt Injection",
        "NISTAML.013",
        "NISTAML.015"
    ],
    "NIST_AI_600-1_Generative_AI_Profile.txt": [
        "Action ID Suggested Action GAI Risks",
        "GV-1.1-001",
        "AI Actor Tasks",
        "Intellectual Property"
    ],
    "NIST_SP_800-207_Zero_Trust.txt": [
        "ZERO TRUST ARCHITECTURE",
        "policy engine",
        "policy administrator",
        "policy enforcement point"
    ],
    "NIST_SP_800-53_Release_5.2.0_Changes.txt": [
        "Summary of Changes",
        "SA-15(13)",
        "SA-24",
        "SI-02(07)"
    ],
    "NIST_SP_800-53_Rev5.txt": [
        "AC-1",
        "AU-2",
        "IA-2",
        "SC-7",
        "Control:",
        "Control Enhancements:",
        "Related Controls:"
    ],
    "NIST_SP_800-61_Rev3_Incident_Response.txt": [
        "Incident Response",
        "CSF Element CSF Element Description Priority Recommendations, Considerations, Notes",
        "Preparation and Lessons Learned",
        "April 2025"
    ]
}

def page_markers(text):
    return re.findall(r"========== PAGE (\d+) ==========", text)

def count_occurrences(text, phrase):
    return text.casefold().count(phrase.casefold())

results = []
overall_pass = True

for filename, required_phrases in REQUIRED_CONTENT.items():
    source_path = SOURCE_DIR / filename
    clean_path = CLEAN_DIR / filename

    checks = []

    if not source_path.exists() or not clean_path.exists():
        results.append({
            "document": filename,
            "status": "FAIL",
            "error": "Original or cleaned file is missing."
        })
        overall_pass = False
        continue

    original = source_path.read_text(encoding="utf-8")
    cleaned = clean_path.read_text(encoding="utf-8")

    original_markers = page_markers(original)
    cleaned_markers = page_markers(cleaned)

    checks.append({
        "check": "Page marker sequence",
        "passed": original_markers == cleaned_markers,
        "original_pages": len(original_markers),
        "cleaned_pages": len(cleaned_markers)
    })

    checks.append({
        "check": "Required content retained",
        "passed": all(
            count_occurrences(cleaned, phrase) > 0
            for phrase in required_phrases
        ),
        "missing_phrases": [
            phrase for phrase in required_phrases
            if count_occurrences(cleaned, phrase) == 0
        ]
    })

    if filename.startswith("CIS_"):
        checks.append({
            "check": "CIS audit labels retained",
            "passed": (
                count_occurrences(cleaned, "From Google Cloud CLI") > 0
                and count_occurrences(cleaned, "From Google Cloud Console") > 0
            )
        })

    if filename == "NIST_SP_800-53_Rev5.txt":
        checks.append({
            "check": "NIST control structure retained",
            "passed": all(
                count_occurrences(cleaned, phrase) > 0
                for phrase in [
                    "Control:",
                    "Control Enhancements:",
                    "Related Controls:"
                ]
            )
        })

    if filename == "NIST_AI_600-1_Generative_AI_Profile.txt":
        checks.append({
            "check": "GAI table header retained",
            "passed": count_occurrences(
                cleaned, "Action ID Suggested Action GAI Risks"
            ) > 0
        })

    document_pass = all(check["passed"] for check in checks)

    results.append({
        "document": filename,
        "status": "PASS" if document_pass else "FAIL",
        "checks": checks,
        "original_characters": len(original),
        "cleaned_characters": len(cleaned)
    })

    if not document_pass:
        overall_pass = False

report = {
    "validation": "CloudSentinel Phase 8.5 cleaned document validation",
    "documents_checked": len(results),
    "overall_status": "PASS" if overall_pass else "FAIL",
    "results": results
}

report_path = REPORT_DIR / "cleaning_validation_report.json"
report_path.write_text(
    json.dumps(report, indent=2, ensure_ascii=False),
    encoding="utf-8"
)

print("=" * 70)
print("CLOUDSENTINEL CLEANED DOCUMENT VALIDATION")
print("=" * 70)

for result in results:
    print(f"\n{result['document']}")
    print("  STATUS:", result["status"])

    for check in result.get("checks", []):
        print(
            "  ",
            "PASS" if check["passed"] else "FAIL",
            "-",
            check["check"]
        )

        if check.get("missing_phrases"):
            print("     Missing:", check["missing_phrases"])

        if check["check"] == "Page marker sequence":
            print(
                f"     Pages: {check['original_pages']} -> "
                f"{check['cleaned_pages']}"
            )

print("\nDocuments checked:", len(results))
print("OVERALL STATUS:", report["overall_status"])
print("Validation report:", report_path)
print("=" * 70)
