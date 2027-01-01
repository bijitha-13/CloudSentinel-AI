"""
CloudSentinel AI
Task 5.11 - CIS Benchmark Mapping

Maps CloudSentinel security findings to the
CIS Google Cloud Platform Foundations Benchmark v5.0.1.

This module is READ ONLY.
It does not modify Google Cloud resources or IAM policies.
"""

from datetime import datetime, timezone
from pathlib import Path
import json


# ---------------------------------------------------------
# 1. PROJECT AND BENCHMARK INFORMATION
# ---------------------------------------------------------

PROJECT_NAME = "CloudSentinel AI"

from project_config import PROJECT_ID

BENCHMARK_NAME = (
    "CIS Google Cloud Platform Foundations Benchmark"
)

BENCHMARK_VERSION = "5.0.1"

REPORT_DIRECTORY = (
    Path(__file__).resolve().parent / "reports"
)

VALID_STATUSES = {
    "PASS",
    "FAIL",
    "MANUAL_REVIEW",
    "NOT_ASSESSED",
    "NOT_APPLICABLE"
}


# ---------------------------------------------------------
# 2. CIS RECOMMENDATION MAPPING
# ---------------------------------------------------------

CIS_MAPPINGS = {

    "3.6": {
        "title": "Ensure SSH access is restricted from the Internet",
        "profile_level": "Level 2",
        "mapped_rule_ids": ["FW-001"],
        "description": (
            "SSH access should not be allowed from "
            "all IPv4 addresses."
        )
    },

    "3.7": {
        "title": "Ensure RDP access is restricted from the Internet",
        "profile_level": "Level 2",
        "mapped_rule_ids": ["FW-002"],
        "description": (
            "RDP access should not be allowed from "
            "all IPv4 addresses."
        )
    },

    "1.7": {
        "title": (
            "Ensure that Service Account User and "
            "Service Account Token Creator roles are "
            "only assigned at the service account level"
        ),
        "profile_level": "Level 1",
        "mapped_rule_ids": ["LOG-002"],
        "description": (
            "Review project-level assignments of "
            "Service Account User and Token Creator roles."
        )
    },

    "4.9": {
        "title": (
            "Ensure Compute Instances Do Not Have Public IP Addresses"
        ),
        "profile_level": "Level 1",
        "mapped_rule_ids": ["VM-001"],
        "description": (
            "Compute Engine instances should not have "
            "external public IP addresses."
        )
    }
}


# ---------------------------------------------------------
# 3. VALIDATE CONTROL ASSESSMENT RESULTS
# ---------------------------------------------------------

def validate_control_assessments(control_assessments):

    if not isinstance(control_assessments, dict):
        raise TypeError(
            "Control assessments must be provided as a dictionary."
        )

    for control_id, assessment in control_assessments.items():

        if control_id not in CIS_MAPPINGS:
            raise ValueError(
                f"Unknown CIS recommendation: {control_id}"
            )

        if not isinstance(assessment, dict):
            raise TypeError(
                f"Assessment for CIS {control_id} must be a dictionary."
            )

        status = assessment.get("status")

        if status not in VALID_STATUSES:
            raise ValueError(
                f"Invalid status for CIS {control_id}: {status}"
            )

        evidence = assessment.get("evidence", "")

        if not isinstance(evidence, str):
            raise TypeError(
                f"Evidence for CIS {control_id} must be a string."
            )


# ---------------------------------------------------------
# 4. FIND FINDINGS MATCHED TO A CIS RECOMMENDATION
# ---------------------------------------------------------

def get_mapped_findings(findings, mapped_rule_ids):

    return [
        finding.copy()
        for finding in findings
        if finding["rule_id"] in mapped_rule_ids
    ]


# ---------------------------------------------------------
# 5. DETERMINE CIS COMPLIANCE STATUS
# ---------------------------------------------------------

def determine_control_status(
    control_id,
    mapped_findings,
    control_assessments
):

    # Explicit assessment evidence takes precedence.
    if control_id in control_assessments:

        assessment = control_assessments[control_id]

        return (
            assessment["status"],
            assessment.get("evidence", ""),
            assessment.get("assessment_method", "Manual verification")
        )

    # Public SSH and RDP findings directly match
    # the respective CIS failure conditions.
    if control_id in ("3.6", "3.7"):

        if mapped_findings:
            return (
                "FAIL",
                "A matching public firewall finding was detected.",
                "CloudSentinel finding evidence"
            )

        return (
            "NOT_ASSESSED",
            "No matching finding was supplied. "
            "Absence of a finding alone does not prove compliance.",
            "Insufficient evidence"
        )

    # A privileged role assignment event does not
    # automatically prove a project-level CIS violation.
    if control_id == "1.7":

        if mapped_findings:
            return (
                "MANUAL_REVIEW",
                "A privileged role assignment event was detected. "
                "Verify whether the assignment is project-level "
                "or service-account-level.",
                "Audit log evidence"
            )

        return (
            "NOT_ASSESSED",
            "Project-level IAM policy evidence is required.",
            "Insufficient evidence"
        )

    # A VM finding can indicate a public IP exposure.
    # No finding does not prove that the inventory was complete.
    if control_id == "4.9":

        if mapped_findings:
            return (
                "FAIL",
                "A matching VM exposure finding was detected. "
                "Verify the external IP address against the CIS audit procedure.",
                "CloudSentinel finding evidence"
            )

        return (
            "NOT_ASSESSED",
            "No matching VM finding was supplied. "
            "A completed VM inventory is required to establish compliance.",
            "Insufficient evidence"
        )

    return (
        "NOT_ASSESSED",
        "No assessment logic is available for this recommendation.",
        "Insufficient evidence"
    )


# ---------------------------------------------------------
# 6. BUILD CIS COMPLIANCE REPORT
# ---------------------------------------------------------

def build_cis_compliance_report(
    findings,
    control_assessments=None
):

    if control_assessments is None:
        control_assessments = {}

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    validate_control_assessments(control_assessments)

    for finding in findings:

        if not isinstance(finding, dict):
            raise TypeError("Every finding must be a dictionary.")

        if not finding.get("rule_id"):
            raise ValueError("Every finding must contain a rule_id.")

    cis_results = []

    mapped_rule_ids = set()

    # Assess each CIS recommendation.
    for control_id, mapping in CIS_MAPPINGS.items():

        rule_ids = mapping["mapped_rule_ids"]

        mapped_findings = get_mapped_findings(
            findings,
            rule_ids
        )

        mapped_rule_ids.update(rule_ids)

        status, evidence, assessment_method = (
            determine_control_status(
                control_id,
                mapped_findings,
                control_assessments
            )
        )

        cis_results.append({

            "cis_recommendation_id": control_id,

            "recommendation_title": mapping["title"],

            "profile_level": mapping["profile_level"],

            "description": mapping["description"],

            "mapped_cloudsentinel_rule_ids": rule_ids,

            "status": status,

            "assessment_method": assessment_method,

            "assessment_evidence": evidence,

            "mapped_findings": mapped_findings

        })

    # Preserve findings without a confirmed CIS mapping.
    unmapped_findings = [
        finding.copy()
        for finding in findings
        if finding["rule_id"] not in mapped_rule_ids
    ]

    # Count CIS recommendation statuses.
    status_summary = {
        status.lower(): sum(
            1
            for result in cis_results
            if result["status"] == status
        )
        for status in VALID_STATUSES
    }

    report = {

        "report_metadata": {

            "project_name": PROJECT_NAME,

            "project_id": PROJECT_ID,

            "benchmark_name": BENCHMARK_NAME,

            "benchmark_version": BENCHMARK_VERSION,

            "assessment_task": "Task 5.11",

            "assessment_mode": "READ ONLY",

            "generated_at_utc": (
                datetime.now(timezone.utc).isoformat()
            )

        },

        "compliance_summary": {

            "total_cis_recommendations": len(cis_results),

            "pass": status_summary["pass"],

            "fail": status_summary["fail"],

            "manual_review": status_summary["manual_review"],

            "not_assessed": status_summary["not_assessed"],

            "not_applicable": status_summary["not_applicable"]

        },

        "cis_recommendations": cis_results,

        "unmapped_findings": unmapped_findings

    }

    return report


# ---------------------------------------------------------
# 7. GENERATE CIS COMPLIANCE JSON REPORT
# ---------------------------------------------------------

def generate_cis_compliance_report(
    findings,
    control_assessments=None
):

    report = build_cis_compliance_report(
        findings,
        control_assessments
    )

    REPORT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = (
        REPORT_DIRECTORY / "cis_compliance_report.json"
    )

    with report_path.open(
        "w",
        encoding="utf-8"
    ) as report_file:

        json.dump(
            report,
            report_file,
            indent=4
        )

    print("\nCIS COMPLIANCE REPORT GENERATED")
    print("=" * 65)

    print(f"Report path: {report_path}")

    print("\nCIS COMPLIANCE SUMMARY")
    print("=" * 65)

    summary = report["compliance_summary"]

    print(
        "Total CIS recommendations:",
        summary["total_cis_recommendations"]
    )

    for status in (
        "pass",
        "fail",
        "manual_review",
        "not_assessed",
        "not_applicable"
    ):

        print(
            f"{status.upper()}:",
            summary[status]
        )

    print(
        "\nUnmapped CloudSentinel findings:",
        len(report["unmapped_findings"])
    )

    return report