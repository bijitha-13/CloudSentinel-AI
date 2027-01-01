from project_config import PROJECT_ID

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
POLICY_DIR = BASE_DIR / "policies"

CHECKOV_FILE = REPORT_DIR / "checkov_terraform_hardened_scan.json"
POLICY_FILE = POLICY_DIR / "cloudsentinel_security.rego"

OPA_TESTS = {
    "secure_terraform_plan": (
        POLICY_DIR / "terraform_plan.json",
        True,
    ),
    "insecure_terraform_plan": (
        POLICY_DIR / "terraform_plan_insecure_test.json",
        False,
    ),
    "insecure_firewall": (
        POLICY_DIR / "firewall_insecure_test.json",
        False,
    ),
    "secure_firewall": (
        POLICY_DIR / "firewall_secure_test.json",
        True,
    ),
}


def load_json(path):
    with path.open("r", encoding="utf-8-sig") as file:
        return json.load(file)


def evaluate_opa(input_file):
    command = [
        "opa",
        "eval",
        "--format", "json",
        "--input", str(input_file),
        "--data", str(POLICY_FILE),
        "data.cloudsentinel.security",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"OPA evaluation failed for {input_file.name}: "
            f"{result.stderr.strip()}"
        )

    output = json.loads(result.stdout)

    if not output.get("result"):
        raise RuntimeError(
            f"OPA returned no policy result for {input_file.name}"
        )

    expression = output["result"][0]["expressions"][0]["value"]
    return expression


def main():
    checkov = load_json(CHECKOV_FILE)
    summary = checkov["summary"]

    passed_checks = checkov["results"]["passed_checks"]
    failed_checks = checkov["results"]["failed_checks"]

    opa_results = {}
    validation_passed = True

    for test_name, (input_file, expected_allow) in OPA_TESTS.items():
        evaluation = evaluate_opa(input_file)
        actual_allow = evaluation.get("allow", False)
        test_passed = actual_allow == expected_allow

        opa_results[test_name] = {
            "input_file": input_file.name,
            "expected_allow": expected_allow,
            "actual_allow": actual_allow,
            "test_passed": test_passed,
            "violations": evaluation.get("violations", []),
        }

        if not test_passed:
            validation_passed = False

    findings = []

    for check in failed_checks:
        findings.append({
            "source": "Checkov",
            "check_id": check.get("check_id"),
            "title": check.get("check_name"),
            "resource": check.get("resource"),
            "severity": check.get("severity") or "UNSPECIFIED",
            "status": "FAILED",
            "recommendation": check.get("guideline"),
        })

    for test_name, result in opa_results.items():
        for violation in result["violations"]:
            findings.append({
                "source": "OPA",
                "check_id": test_name,
                "title": violation,
                "resource": None,
                "severity": "HIGH",
                "status": "POLICY_VIOLATION",
                "recommendation": (
                    "Review the Terraform resource configuration "
                    "and correct the policy violation."
                ),
            })

    report = {
        "report_name": "CloudSentinel AI Infrastructure Security Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": PROJECT_ID,
        "assessment_scope": "Local Terraform test configurations",
        "deployment_performed": False,
        "checkov": {
            "version": summary.get("checkov_version"),
            "resource_count": summary.get("resource_count", 0),
            "passed": summary.get("passed", 0),
            "failed": summary.get("failed", 0),
            "skipped": summary.get("skipped", 0),
            "parsing_errors": summary.get("parsing_errors", 0),
            "passed_check_ids": [
                item.get("check_id") for item in passed_checks
            ],
        },
        "opa": {
            "policy_file": POLICY_FILE.name,
            "evaluations": opa_results,
            "evaluation_count": len(opa_results),
            "evaluation_tests_passed": sum(
                item["test_passed"] for item in opa_results.values()
            ),
            "evaluation_tests_failed": sum(
                not item["test_passed"] for item in opa_results.values()
            ),
        },
        "findings": findings,
        "finding_count": len(findings),
        "overall_validation": (
            "PASS"
            if validation_passed and summary.get("failed", 0) == 0
            else "REVIEW_REQUIRED"
        ),
        "limitations": [
            "Firewall policy currently checks IPv4 0.0.0.0/0 only.",
            "Firewall ports and protocols are not evaluated.",
            "Only the supplied local Terraform plans and test inputs were assessed.",
            "This report does not represent a live GCP infrastructure scan."
        ],
    }

    output_file = REPORT_DIR / "iac_security_assessment_report.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== CLOUDSENTINEL IaC SECURITY REPORT ==========")
    print(f"Checkov version: {summary.get('checkov_version')}")
    print(f"Resources scanned: {summary.get('resource_count', 0)}")
    print(f"Checkov passed: {summary.get('passed', 0)}")
    print(f"Checkov failed: {summary.get('failed', 0)}")
    print(f"OPA evaluations: {len(opa_results)}")
    print(f"OPA tests passed: {report['opa']['evaluation_tests_passed']}")
    print(f"OPA tests failed: {report['opa']['evaluation_tests_failed']}")
    print(f"Total findings: {len(findings)}")
    print(f"Overall validation: {report['overall_validation']}")
    print(f"Report saved: {output_file}")


if __name__ == "__main__":
    main()
