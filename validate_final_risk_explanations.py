
import json
from pathlib import Path
from collections import Counter

REPORT = Path("reports/security_finding_explanations_report.json")
BACKUP = Path(
    "reports/security_finding_explanations_report.backup_20261218_223728.json"
)

errors = []
checks = []

def check(condition, message):
    if condition:
        checks.append(message)
        print(f"[PASS] {message}")
    else:
        errors.append(message)
        print(f"[FAIL] {message}")

report = json.loads(REPORT.read_text(encoding="utf-8"))
backup = json.loads(BACKUP.read_text(encoding="utf-8"))

findings = report.get("findings", [])
original = backup.get("findings", [])

print("\nCLOUDSENTINEL AI - FINAL RISK EXPLANATION VALIDATION")
print("=" * 65)

# 1. Finding inventory
check(len(findings) == 19, "Exactly 19 findings in final report")
check(len(original) == 19, "Backup contains all 19 original findings")

# 2. Original finding content and generated text preservation
preserved = len(findings) == len(original)

if preserved:
    for current, previous in zip(findings, original):
        for field in (
            "finding",
            "explanation",
            "evidence_limitations",
            "recommendation_review",
            "generation_method",
            "model_used",
            "generation_status",
        ):
            if current.get(field) != previous.get(field):
                preserved = False
                break
        if not preserved:
            break

check(
    preserved,
    "Original findings, explanations, limitations and recommendations preserved"
)

# 3. Generation status
statuses = Counter(item.get("generation_status") for item in findings)

check(
    statuses == Counter({"GENERATED": 15, "PARTIAL_EVIDENCE": 4}),
    "Generation status counts: 15 GENERATED and 4 PARTIAL_EVIDENCE"
)

# 4. Source structure and content
required_source_fields = {
    "citation",
    "source_file",
    "page_number",
    "distance",
    "relevance_assessment",
    "excerpt",
}

source_structure_ok = True

for item in findings:
    for source in item.get("sources", []):
        if not required_source_fields.issubset(source):
            source_structure_ok = False
        if not source.get("citation") or not source.get("source_file"):
            source_structure_ok = False
        if not source.get("page_number") or not source.get("excerpt"):
            source_structure_ok = False

check(source_structure_ok, "All saved citations contain required source metadata")

all_have_sources = all(item.get("sources") for item in findings)
check(all_have_sources, "Every finding has at least one saved source")

# 5. Rule-specific direct evidence
direct_rules = {
    "FW-001": ["0.0.0.0/0", "ssh", "port 22"],
    "FW-002": ["0.0.0.0/0", "rdp", "port 3389"],
    "FW-003": [
        "default-allow-internal",
        "all protocols and ports",
        "among instances",
    ],
    "FW-004": [
        "default-allow-icmp",
        "icmp",
        "any source",
    ],
    "LOG-002": [
        "service account token creator",
        "impersonate",
    ],
}

direct_evidence_ok = True

for rule_id, required_terms in direct_rules.items():
    matching = [
        item for item in findings
        if item.get("finding", {}).get("rule_id") == rule_id
    ]

    valid = bool(matching)

    for item in matching:
        sources = item.get("sources", [])
        direct_sources = [
            source for source in sources
            if source.get("relevance_assessment") == "DIRECT_CIS_SUPPORT"
        ]

        excerpts = " ".join(
            source.get("excerpt", "").lower()
            for source in direct_sources
        )

        if not direct_sources or not all(
            term in excerpts for term in required_terms
        ):
            valid = False

    check(valid, f"{rule_id}: direct evidence excerpt contains required terms")

    if not valid:
        direct_evidence_ok = False

# 6. LOG-001 must remain contextual
log_items = [
    item for item in findings
    if item.get("finding", {}).get("rule_id") == "LOG-001"
]

log_context_ok = (
    len(log_items) == 10
    and all(
        item.get("sources")
        and all(
            source.get("relevance_assessment") == "AUDIT_CONTEXT_SUPPORT"
            for source in item["sources"]
        )
        for item in log_items
    )
)

check(log_context_ok, "All 10 LOG-001 findings use contextual evidence only")

# 7. FW-005 must remain partial and contextual
fw5_items = [
    item for item in findings
    if item.get("finding", {}).get("rule_id") == "FW-005"
]

fw5_ok = (
    len(fw5_items) == 4
    and all(
        item.get("generation_status") == "PARTIAL_EVIDENCE"
        and item.get("sources")
        and all(
            source.get("relevance_assessment")
            == "LIMITED_CONTEXTUAL_SUPPORT"
            for source in item["sources"]
        )
        for item in fw5_items
    )
)

check(fw5_ok, "All 4 FW-005 findings remain partial with limited contextual support")

# 8. Refresh summary
summary = report.get("citation_refresh_summary", {})

check(
    summary.get("findings_processed") == 19
    and summary.get("findings_with_matching_sources") == 19
    and summary.get("findings_without_matching_sources") == 0,
    "Citation refresh summary confirms 19 matched and 0 unmatched"
)

check(
    "Contextual citations are not treated as direct evidence."
    in summary.get("validation", ""),
    "Report explicitly distinguishes contextual from direct evidence"
)

# Final result
print("\n" + "=" * 65)
print(f"Checks passed: {len(checks)}")
print(f"Checks failed: {len(errors)}")

if errors:
    print("\nFINAL RESULT: VALIDATION FAILED")
    raise SystemExit(1)

print("\nFINAL RESULT: ALL VALIDATION CHECKS PASSED")
