import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_DIRECTORY = PROJECT_ROOT / "reports"


IAM_REPORTS = {
    "findings": "iam_security_findings_report.json",
    "policies": "iam_policy_collection_report.json",
    "permissions": "iam_excessive_permissions_refined.json",
    "recommendations": "custom_iam_role_recommendations.json",
    "default_service_account": "default_service_account_iam_assessment.json",
}


def load_iam_report(report_type):
    filename = IAM_REPORTS.get(report_type)

    if filename is None:
        raise ValueError("Unsupported IAM report type.")

    report_path = REPORT_DIRECTORY / filename

    if not report_path.is_file():
        raise FileNotFoundError(
            f"IAM report not found: {filename}"
        )

    with report_path.open("r", encoding="utf-8") as report_file:
        return json.load(report_file)


def get_iam_analysis():
    return load_iam_report("findings")


def get_iam_policies():
    return load_iam_report("policies")


def get_iam_permissions():
    return load_iam_report("permissions")


def get_iam_recommendations():
    return load_iam_report("recommendations")


def get_default_service_account_analysis():
    return load_iam_report("default_service_account")
