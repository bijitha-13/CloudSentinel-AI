import csv
import json
from pathlib import Path
from datetime import datetime, timezone

from knowledge_base.retrieval import CloudSentinelRetriever

INPUT_FILE = Path("reports/security_findings.csv")
OUTPUT_FILE = Path("reports/security_finding_explanations_report.json")

retriever = CloudSentinelRetriever()

RULE_CONFIG = {
    "FW-001": {
        "query": "CIS Google Cloud ensure SSH access restricted from internet "
                 "0.0.0.0/0 ingress TCP port 22 source IP ranges",
        "evidence_assessment": "DIRECT_CIS_SUPPORT",
    },
    "FW-002": {
        "query": "CIS Google Cloud ensure RDP access restricted from internet "
                 "0.0.0.0/0 ingress TCP port 3389 source IP ranges",
        "evidence_assessment": "DIRECT_CIS_SUPPORT",
    },
    "FW-003": {
        "query": "CIS Google Cloud default-allow-internal ingress all protocols "
                 "all ports instances within network default network section 3.1",
        "evidence_assessment": "DIRECT_CIS_SUPPORT",
    },
    "FW-004": {
        "query": "CIS Google Cloud default-allow-icmp ingress ICMP traffic "
                 "from any source default network section 3.1",
        "evidence_assessment": "DIRECT_CIS_SUPPORT",
    },
    "FW-005": {
        "query": "Google Cloud VPC firewall rule logging traffic logging "
                 "logging enabled disabled visibility firewall logs",
        "evidence_assessment": "LIMITED_DIRECT_SUPPORT",
    },
    "LOG-001": {
        "query": "Google Cloud IAM SetIamPolicy audit event policy modification "
                 "audit logs actor principal resource review authorization",
        "evidence_assessment": "AUDIT_CONTEXT_SUPPORT",
    },
    "LOG-002": {
        "query": "CIS Google Cloud section 1.7 Service Account Token Creator "
                 "role impersonation specific service account least privilege",
        "evidence_assessment": "DIRECT_CIS_SUPPORT",
    },
}


def explain_finding(finding):
    rule_id = finding["rule_id"]
    resource = finding["resource"]
    evidence = finding["evidence"]
    recommendation = finding["recommendation"]

    if rule_id == "FW-001":
        explanation = (
            f"The firewall finding reports that resource '{resource}' allows "
            f"SSH traffic from source 0.0.0.0/0 on TCP port 22. "
            "This represents an unrestricted IPv4 source range for the "
            "SSH rule. If the rule applies to active workloads, it can "
            "increase their exposure to connection attempts from external "
            "IPv4 addresses. The finding alone does not establish that a "
            "VM is attached to the rule, that an SSH service is listening, "
            "or that the service is reachable or has been compromised."
        )
        limitation = (
            "The finding does not establish VM attachment, effective "
            "reachability, a listening SSH service, or successful access."
        )

    elif rule_id == "FW-002":
        explanation = (
            f"The firewall finding reports that resource '{resource}' allows "
            f"RDP traffic from source 0.0.0.0/0 on TCP port 3389. "
            "This represents an unrestricted IPv4 source range for the "
            "RDP rule. If the rule applies to active workloads, it can "
            "increase their exposure to connection attempts from external "
            "IPv4 addresses. The finding alone does not establish that a "
            "VM is attached to the rule, that an RDP service is listening, "
            "or that the service is reachable or has been compromised."
        )
        limitation = (
            "The finding does not establish VM attachment, effective "
            "reachability, a listening RDP service, or successful access."
        )

    elif rule_id == "FW-003":
        explanation = (
            f"The firewall finding reports that resource '{resource}' allows "
            f"TCP and UDP traffic across all ports from source range "
            f"10.128.0.0/9. This is broad internal ingress access within "
            "the specified source range, rather than an Internet-wide "
            "0.0.0.0/0 rule. Allowing all TCP and UDP ports can permit more "
            "internal communication than a workload requires. Restricting "
            "the rule to necessary protocols, ports, and sources supports "
            "network segmentation and least-privilege access."
        )
        limitation = (
            "The source is the internal range 10.128.0.0/9. This finding "
            "does not establish that every workload is reachable or that "
            "unauthorized lateral movement occurred."
        )

    elif rule_id == "FW-004":
        explanation = (
            f"The firewall finding reports that resource '{resource}' allows "
            f"ICMP ingress traffic from source 0.0.0.0/0. This permits "
            "ICMP traffic from any IPv4 source under the rule's matching "
            "conditions. Broad inbound network access should be reviewed "
            "against operational requirements, and the permitted source "
            "range should be narrowed where unrestricted ICMP is not needed."
        )
        limitation = (
            "The finding establishes the firewall rule configuration. "
            "It does not establish that a host is reachable, that an attack "
            "occurred, or that the rule caused service disruption."
        )

    elif rule_id == "FW-005":
        explanation = (
            f"The finding reports that firewall logging is disabled for "
            f"resource '{resource}'. This reduces the traffic-level "
            "visibility provided by logging for traffic matched by this "
            "specific firewall rule. It can make investigation and review "
            "of matching traffic more difficult. This setting does not, "
            "by itself, establish that Cloud Audit Logs, Cloud Logging, "
            "or all project logging is disabled."
        )
        limitation = (
            "This finding concerns the firewall rule's logging setting. "
            "It does not establish that project-wide logging or Cloud "
            "Audit Logs are disabled. The retrieved CIS firewall-change "
            "monitoring control is related context, not a direct validation "
            "of per-rule traffic logging."
        )

    elif rule_id == "LOG-001":
        explanation = (
            f"The audit finding records an IAM policy modification event "
            f"associated with resource '{resource}'. The recorded evidence "
            "identifies a SetIamPolicy operation. IAM policy changes can "
            "alter which identities have access to cloud resources, so "
            "the event should be reviewed against the approved change "
            "record and the expected administrative activity. An audit "
            "event alone does not establish that the change was malicious, "
            "unauthorized, or resulted in excessive permissions."
        )
        limitation = (
            "The recorded event alone does not establish the complete "
            "before-and-after policy difference, business approval, or "
            "whether the resulting access was inappropriate. Review the "
            "policy delta, actor, principal, resource, and change record."
        )

    elif rule_id == "LOG-002":
        explanation = (
            f"The audit finding records the addition of the "
            "roles/iam.serviceAccountTokenCreator role associated with "
            f"resource '{resource}'. This role can allow its holder to "
            "impersonate the relevant service account and obtain tokens "
            "as that identity, subject to the effective permissions and "
            "scope. Service account impersonation can expose the permissions "
            "available to the target service account. Confirm that the "
            "assignment was approved, identify the principal and target "
            "service account, and verify that the access scope is limited "
            "to the required service account and business purpose."
        )
        limitation = (
            "The event records a role addition. It does not establish that "
            "the role was used to impersonate the service account, that "
            "tokens were created, or that the target identity was abused. "
            "The exact effective permissions and authorization must be "
            "reviewed separately."
        )

    else:
        explanation = (
            f"No deterministic explanation template exists for rule {rule_id}."
        )
        limitation = "Manual review is required."

    return {
        "explanation": explanation,
        "evidence_limitations": limitation,
        "recommendation_review": recommendation,
    }


def load_existing():
    if not OUTPUT_FILE.exists():
        return []

    try:
        with OUTPUT_FILE.open("r", encoding="utf-8") as file:
            data = json.load(file)
        return data.get("findings", [])
    except (json.JSONDecodeError, OSError):
        return []


def save_report(findings):
    report = {
        "report_name": "CloudSentinel AI Risk Explanation Report",
        "generation_method": "deterministic_templates_with_local_RAG",
        "model_used": None,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(INPUT_FILE),
        "total_findings": len(findings),
        "generation_status_counts": {
            "GENERATED": sum(
                item["generation_status"] == "GENERATED"
                for item in findings
            ),
            "PARTIAL_EVIDENCE": sum(
                item["generation_status"] == "PARTIAL_EVIDENCE"
                for item in findings
            ),
        },
        "findings": findings,
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)


if not INPUT_FILE.exists():
    raise FileNotFoundError(f"Input findings CSV not found: {INPUT_FILE}")

with INPUT_FILE.open("r", encoding="utf-8-sig", newline="") as file:
    source_findings = list(csv.DictReader(file))

if not source_findings:
    raise ValueError("The source findings CSV contains no findings.")

required_columns = {
    "rule_id", "title", "severity",
    "resource", "evidence", "recommendation"
}

missing_columns = required_columns - set(source_findings[0].keys())

if missing_columns:
    raise ValueError(f"Missing CSV columns: {sorted(missing_columns)}")

generated = load_existing()
completed_keys = {
    (item["finding"]["rule_id"], item["finding"]["resource"],
     item["finding"]["evidence"])
    for item in generated
}

print("Source findings:", len(source_findings))
print("Previously generated:", len(generated))

for index, finding in enumerate(source_findings, start=1):
    key = (
        finding["rule_id"],
        finding["resource"],
        finding["evidence"]
    )

    if key in completed_keys:
        print(f"[{index}/{len(source_findings)}] SKIPPED:", finding["rule_id"])
        continue

    rule_id = finding["rule_id"]

    if rule_id not in RULE_CONFIG:
        print(f"[{index}/{len(source_findings)}] UNSUPPORTED:", rule_id)
        continue

    print(f"\n[{index}/{len(source_findings)}] Processing:", rule_id)

    config = RULE_CONFIG[rule_id]
    results = retriever.search(
        query=config["query"],
        top_k=3
    )

    explanation_data = explain_finding(finding)

    sources = []
    for result in results:
        sources.append({
            "citation": result["citation"],
            "distance": round(float(result["distance"]), 4),
            "relevance_assessment": config["evidence_assessment"],
            "excerpt": result["document"][:450].strip()
        })

    status = (
        "PARTIAL_EVIDENCE"
        if rule_id == "FW-005"
        else "GENERATED"
    )

    item = {
        "finding": finding,
        "explanation": explanation_data["explanation"],
        "evidence_limitations": explanation_data["evidence_limitations"],
        "recommendation_review": explanation_data["recommendation_review"],
        "sources": sources,
        "generation_method": "deterministic_template_with_local_RAG",
        "model_used": None,
        "generation_status": status
    }

    generated.append(item)
    completed_keys.add(key)
    save_report(generated)

    print("Status:", status)
    print("Retrieved sources:", len(sources))
    print("Saved progress.")

print("\nEXPLANATION GENERATION FINISHED")
print("Input findings:", len(source_findings))
print("Generated records:", len(generated))
print("Output:", OUTPUT_FILE.resolve())
