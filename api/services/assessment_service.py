import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORT_DIRECTORY = PROJECT_ROOT / "reports"


def load_report(filename):
    report_path = REPORT_DIRECTORY / filename

    if not report_path.is_file():
        raise FileNotFoundError(
            f"Assessment report not found: {filename}"
        )

    with report_path.open("r", encoding="utf-8") as report_file:
        return json.load(report_file)


def get_assessment_report():
    return load_report("security_assessment_report.json")


def get_cis_compliance_report():
    return load_report("cis_compliance_report.json")
