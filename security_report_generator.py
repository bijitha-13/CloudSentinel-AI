
import csv
import json
from pathlib import Path
from datetime import datetime, timezone


# ---------------------------------------------------------
# CLOUDSENTINEL AI
# TASK 5.10: STRUCTURED SECURITY ASSESSMENT REPORTS
# ---------------------------------------------------------

PROJECT_NAME = "CloudSentinel AI"
from project_config import PROJECT_ID
REPORT_VERSION = "1.0"

VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
}

SEVERITY_ORDER = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
)

REQUIRED_FINDING_FIELDS = (
    "rule_id",
    "title",
    "severity",
    "resource",
    "evidence",
    "recommendation"
)

REPORT_DIRECTORY = Path(__file__).resolve().parent / "reports"


# ---------------------------------------------------------
# 1. VALIDATE SECURITY FINDINGS
# ---------------------------------------------------------

def validate_findings(findings):

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    for index, finding in enumerate(findings):

        if not isinstance(finding, dict):
            raise TypeError(
                f"Finding at index {index} must be a dictionary."
            )

        missing_fields = [
            field
            for field in REQUIRED_FINDING_FIELDS
            if field not in finding
        ]

        if missing_fields:
            raise ValueError(
                f"Finding at index {index} is missing fields: "
                f"{', '.join(missing_fields)}"
            )

        for field in REQUIRED_FINDING_FIELDS:

            if not isinstance(finding[field], str):
                raise TypeError(
                    f"Field '{field}' in finding at index {index} "
                    "must be a string."
                )

            if not finding[field].strip():
                raise ValueError(
                    f"Field '{field}' in finding at index {index} "
                    "cannot be empty."
                )

        severity = finding["severity"].upper()

        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity '{finding['severity']}' "
                f"in finding {finding['rule_id']}."
            )

        finding["severity"] = severity


# ---------------------------------------------------------
# 2. SORT FINDINGS BY SEVERITY
# ---------------------------------------------------------

def sort_findings(findings):

    severity_priority = {
        severity: index
        for index, severity in enumerate(SEVERITY_ORDER)
    }

    return sorted(
        findings,
        key=lambda finding: severity_priority[
            finding["severity"]
        ]
    )


# ---------------------------------------------------------
# 3. GENERATE SEVERITY SUMMARY
# ---------------------------------------------------------

def generate_severity_summary(findings):

    summary = {
        severity: 0
        for severity in SEVERITY_ORDER
    }

    for finding in findings:

        summary[finding["severity"]] += 1

    return {
        "critical": summary["CRITICAL"],
        "high": summary["HIGH"],
        "medium": summary["MEDIUM"],
        "low": summary["LOW"]
    }


# ---------------------------------------------------------
# 4. BUILD STRUCTURED ASSESSMENT REPORT
# ---------------------------------------------------------

def build_assessment_report(findings):

    validate_findings(findings)

    sorted_findings = sort_findings(findings)

    assessment_time = datetime.now(
        timezone.utc
    ).isoformat()

    severity_summary = generate_severity_summary(
        sorted_findings
    )

    report = {

        "report_metadata": {

            "project_name": PROJECT_NAME,

            "project_id": PROJECT_ID,

            "assessment_type": "Cloud Security Assessment",

            "assessment_task": "Task 5.10",

            "assessment_mode": "READ ONLY",

            "report_version": REPORT_VERSION,

            "generated_at_utc": assessment_time

        },

        "assessment_summary": {

            "total_findings": len(sorted_findings),

            **severity_summary

        },

        "findings": sorted_findings

    }

    return report


# ---------------------------------------------------------
# 5. GENERATE JSON REPORT
# ---------------------------------------------------------

def generate_json_report(report):

    REPORT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = (
        REPORT_DIRECTORY /
        "security_assessment_report.json"
    )

    with report_path.open(
        "w",
        encoding="utf-8"
    ) as report_file:

        json.dump(
            report,
            report_file,
            indent=4,
            ensure_ascii=False
        )

    return report_path


# ---------------------------------------------------------
# 6. GENERATE CSV FINDINGS REPORT
# ---------------------------------------------------------

def generate_csv_report(findings):

    validate_findings(findings)

    sorted_findings = sort_findings(findings)

    REPORT_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = (
        REPORT_DIRECTORY /
        "security_findings.csv"
    )

    csv_fields = [
        "rule_id",
        "title",
        "severity",
        "resource",
        "evidence",
        "recommendation"
    ]

    with report_path.open(
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as report_file:

        writer = csv.DictWriter(
            report_file,
            fieldnames=csv_fields
        )

        writer.writeheader()

        for finding in sorted_findings:

            writer.writerow({
                field: finding[field]
                for field in csv_fields
            })

    return report_path


# ---------------------------------------------------------
# 7. GENERATE ALL ASSESSMENT REPORTS
# ---------------------------------------------------------

def generate_assessment_reports(findings):

    report = build_assessment_report(findings)

    json_path = generate_json_report(report)

    csv_path = generate_csv_report(
        report["findings"]
    )

    print("\nSTRUCTURED SECURITY REPORTS GENERATED")
    print("=" * 65)

    print(f"JSON report: {json_path}")
    print(f"CSV report:  {csv_path}")

    print("\nREPORT SUMMARY")
    print("=" * 65)

    print(
        "Total findings:",
        report["assessment_summary"]["total_findings"]
    )

    for severity in (
        "critical",
        "high",
        "medium",
        "low"
    ):

        print(
            f"{severity.upper()}:",
            report["assessment_summary"][severity]
        )

    return report
