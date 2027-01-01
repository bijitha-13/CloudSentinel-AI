import json
import re
import shutil
from pathlib import Path
from datetime import datetime, timezone

from knowledge_base.retrieval import CloudSentinelRetriever

REPORT = Path("reports/security_finding_explanations_report.json")
SOURCE_TYPE = "CIS Google Cloud Benchmark"


def normalize(value):
    return re.sub(r"\s+", " ", str(value or "")).lower()


def contains_any(text, terms):
    return any(term in text for term in terms)


def evidence_check(rule_id, document):
    text = normalize(document)

    if rule_id == "FW-001":
        # SSH must be explicitly tied to TCP port 22 and unrestricted sources.
        valid = (
            contains_any(text, ["ssh"])
            and contains_any(text, ["port 22", "tcp port 22"])
            and contains_any(text, ["0.0.0.0/0", "any source", "internet"])
            and contains_any(text, ["ingress", "incoming"])
        )
        return valid, "DIRECT_CIS_SUPPORT" if valid else None

    if rule_id == "FW-002":
        # RDP must be explicitly tied to TCP port 3389 and unrestricted sources.
        valid = (
            contains_any(text, ["rdp"])
            and contains_any(text, ["port 3389", "tcp port 3389"])
            and contains_any(text, ["0.0.0.0/0", "any source", "internet"])
            and contains_any(text, ["ingress", "incoming"])
        )
        return valid, "DIRECT_CIS_SUPPORT" if valid else None

    if rule_id == "FW-003":
        valid = (
            "default-allow-internal" in text
            and contains_any(text, ["all protocols", "all protocol"])
            and ("all protocols and ports" in text or "all ports" in text or "all port" in text)
            and contains_any(text, ["ingress", "among instances"])
        )
        return valid, "DIRECT_CIS_SUPPORT" if valid else None

    if rule_id == "FW-004":
        valid = (
            "default-allow-icmp" in text
            and "icmp" in text
            and contains_any(text, ["any source", "from any source"])
            and contains_any(text, ["ingress", "traffic"])
        )
        return valid, "DIRECT_CIS_SUPPORT" if valid else None

    if rule_id == "LOG-002":
        valid = (
            contains_any(text, ["token creator"])
            and "service account" in text
            and contains_any(text, ["impersonat", "generate access token", "access token"])
        )
        return valid, "DIRECT_CIS_SUPPORT" if valid else None

    if rule_id == "LOG-001":
        # This supports audit visibility, not authorization or maliciousness.
        valid = (
            contains_any(text, ["audit", "logging", "log entries"])
            and contains_any(text, ["iam", "policy", "setiampolicy", "admin activity"])
        )
        return valid, "AUDIT_CONTEXT_SUPPORT" if valid else None

    if rule_id == "FW-005":
        # Context about firewall-rule change monitoring is not proof of
        # per-rule traffic logging requirements.
        valid = (
            "firewall" in text
            and contains_any(text, ["logging", "logs", "metric", "alert"])
            and contains_any(text, ["rule", "rules", "changes"])
        )
        return valid, "LIMITED_CONTEXTUAL_SUPPORT" if valid else None

    return False, None




def build_evidence_excerpt(rule_id, document):
    """Keep the passage surrounding rule-specific supporting evidence."""
    text = re.sub(r"\s+", " ", str(document or "")).strip()
    lower = text.lower()

    anchors = {
        "FW-001": [
            "generic (0.0.0.0/0)", "0.0.0.0/0",
            "ssh on port 22", "port 22"
        ],
        "FW-002": [
            "generic (0.0.0.0/0)", "0.0.0.0/0",
            "rdp on port 3389", "port 3389"
        ],
        "FW-003": ["default-allow-internal:"],
        "FW-004": ["default-allow-icmp:"],
        "LOG-002": [
            "service account token creator",
            "token creator roles",
            "token creator"
        ],
        "LOG-001": [
            "auditconfigs", "admin activity logs",
            "setiampolicy", "iam policy"
        ],
        "FW-005": [
            'resource.type="gce_firewall_rule"',
            "firewall rule changes"
        ],
    }

    position = -1

    for anchor in anchors.get(rule_id, []):
        position = lower.find(anchor)
        if position >= 0:
            break

    if position < 0:
        return text[:700].strip()

    start = max(0, position - 300)
    end = min(len(text), position + 600)

    return text[start:end].strip()

RULES = {
    "FW-001": "CIS Google Cloud section 3.6 SSH access restricted from internet TCP port 22 source ranges",
    "FW-002": "CIS Google Cloud section 3.7 RDP access restricted from internet TCP port 3389 source ranges",
    "FW-003": "CIS Google Cloud section 3.1 default-allow-internal ingress all protocols and ports among instances",
    "FW-004": "CIS Google Cloud section 3.1 default-allow-icmp ingress ICMP traffic from any source",
    "FW-005": "Google Cloud firewall rule logging monitoring firewall rule changes metrics alerts",
    "LOG-001": "Google Cloud IAM SetIamPolicy audit logs policy modification Admin Activity",
    "LOG-002": "CIS Google Cloud section 1.7 Service Account Token Creator impersonation service account",
}


if not REPORT.exists():
    raise FileNotFoundError(f"Report not found: {REPORT}")

with REPORT.open("r", encoding="utf-8") as file:
    report = json.load(file)

findings = report.get("findings", [])

if len(findings) != 19:
    raise ValueError(
        f"Expected 19 findings, found {len(findings)}. "
        "Report was not modified."
    )

for item in findings:
    if not all(key in item for key in ["finding", "explanation"]):
        raise ValueError(
            "A finding is missing its original finding or explanation. "
            "Report was not modified."
        )

backup = REPORT.with_name(
    f"{REPORT.stem}.backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
)
shutil.copy2(REPORT, backup)

retriever = CloudSentinelRetriever()

print("\nSTRICT CITATION REFRESH")
print("=" * 70)
print("Existing findings:", len(findings))
print("Backup:", backup)

updated = 0
no_matches = []
rule_summary = {}

for index, item in enumerate(findings, start=1):
    finding = item["finding"]
    rule_id = finding.get("rule_id")

    if rule_id not in RULES:
        print(f"[{index}/19] Unsupported rule: {rule_id}")
        item["sources"] = []
        item["source_refresh_status"] = "UNSUPPORTED_RULE"
        continue

    candidates = retriever.search(
        query=RULES[rule_id],
        top_k=50,
        source_type=SOURCE_TYPE
    )

    selected = []
    seen = set()

    for result in candidates:
        document = result.get("document", "")
        valid, assessment = evidence_check(rule_id, document)

        if not valid:
            continue

        identity = (
            result.get("source_file"),
            result.get("page_number"),
            normalize(document)
        )

        if identity in seen:
            continue

        seen.add(identity)

        selected.append({
            "citation": result["citation"],
            "source_file": result["source_file"],
            "page_number": result["page_number"],
            "distance": round(float(result["distance"]), 4),
            "relevance_assessment": assessment,
            "excerpt": build_evidence_excerpt(rule_id, document)
        })

        if len(selected) == 3:
            break

    item["sources"] = selected
    item["source_refresh_status"] = (
        "REFRESHED" if selected else "NO_MATCHING_EVIDENCE"
    )

    if not selected:
        no_matches.append((rule_id, finding.get("resource")))

    updated += 1
    rule_summary.setdefault(rule_id, []).append(len(selected))

    print(f"[{index}/19] {rule_id}: {len(selected)} verified source(s)")

    for source in selected:
        print(
            "   ",
            source["citation"],
            "|",
            source["relevance_assessment"],
            "| distance:",
            source["distance"]
        )

report["findings"] = findings
report["citation_refresh_method"] = (
    "strict_rule_specific_passage_validation_over_local_CIS_RAG"
)
report["citation_refresh_timestamp_utc"] = (
    datetime.now(timezone.utc).isoformat()
)
report["citation_refresh_summary"] = {
    "findings_processed": updated,
    "findings_with_matching_sources": updated - len(no_matches),
    "findings_without_matching_sources": len(no_matches),
    "rule_source_counts": rule_summary,
    "validation": (
        "Each selected passage passed rule-specific content checks. "
        "Contextual citations are not treated as direct evidence."
    )
}

with REPORT.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=2, ensure_ascii=False)

print("\nSTRICT CITATION REFRESH FINISHED")
print("=" * 70)
print("Findings processed:", updated)
print("Findings with matching sources:", updated - len(no_matches))
print("Findings without matching sources:", len(no_matches))
print("Updated report:", REPORT)
print("Backup:", backup)

if no_matches:
    print("\nFINDINGS NEEDING MANUAL EVIDENCE REVIEW:")
    for rule_id, resource in no_matches:
        print("-", rule_id, "|", resource)

print("\nRULE SOURCE COUNTS:")
for rule_id, counts in rule_summary.items():
    print(f"{rule_id}: {counts}")



