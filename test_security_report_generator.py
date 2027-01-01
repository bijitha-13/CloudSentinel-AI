from project_config import PROJECT_ID

import csv
import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from security_report_generator import (
    validate_findings,
    sort_findings,
    generate_severity_summary,
    build_assessment_report,
    generate_json_report,
    generate_csv_report,
    generate_assessment_reports
)


# ---------------------------------------------------------
# TASK 5.10: SECURITY REPORT GENERATION TESTS
# ---------------------------------------------------------

class TestSecurityReportGenerator(unittest.TestCase):

    def setUp(self):

        self.sample_findings = [

            {
                "rule_id": "FW-001",
                "title": "Public SSH Access",
                "severity": "HIGH",
                "resource": "default-allow-ssh",
                "evidence": "0.0.0.0/0 allows TCP port 22",
                "recommendation": "Restrict SSH access."
            },

            {
                "rule_id": "FW-004",
                "title": "Public ICMP Access",
                "severity": "MEDIUM",
                "resource": "default-allow-icmp",
                "evidence": "0.0.0.0/0 allows ICMP",
                "recommendation": "Restrict ICMP access."
            },

            {
                "rule_id": "LOG-002",
                "title": "Privileged IAM Role Addition",
                "severity": "HIGH",
                "resource": "Cloud IAM policy",
                "evidence": "A privileged role was added.",
                "recommendation": "Review the IAM change."
            },

            {
                "rule_id": "FW-005",
                "title": "Firewall Logging Disabled",
                "severity": "LOW",
                "resource": "default-allow-ssh",
                "evidence": "Firewall logging configuration absent.",
                "recommendation": "Enable firewall logging."
            }

        ]

        self.temp_directory = tempfile.TemporaryDirectory()

        self.report_directory = Path(
            self.temp_directory.name
        )

    def tearDown(self):

        self.temp_directory.cleanup()

    # -----------------------------------------------------
    # TEST 1: VALID FINDINGS
    # -----------------------------------------------------

    def test_valid_findings_are_accepted(self):

        validate_findings(self.sample_findings)

    # -----------------------------------------------------
    # TEST 2: INVALID SEVERITY
    # -----------------------------------------------------

    def test_invalid_severity_is_rejected(self):

        findings = [
            {
                **self.sample_findings[0],
                "severity": "REVIEW"
            }
        ]

        with self.assertRaises(ValueError):

            validate_findings(findings)

    # -----------------------------------------------------
    # TEST 3: MISSING EVIDENCE
    # -----------------------------------------------------

    def test_missing_evidence_is_rejected(self):

        findings = [
            {
                "rule_id": "FW-001",
                "title": "Public SSH Access",
                "severity": "HIGH",
                "resource": "default-allow-ssh",
                "recommendation": "Restrict SSH access."
            }
        ]

        with self.assertRaises(ValueError):

            validate_findings(findings)

    # -----------------------------------------------------
    # TEST 4: SEVERITY SORTING
    # -----------------------------------------------------

    def test_findings_are_sorted_by_severity(self):

        validate_findings(self.sample_findings)

        sorted_findings = sort_findings(
            self.sample_findings
        )

        severities = [
            finding["severity"]
            for finding in sorted_findings
        ]

        self.assertEqual(
            severities,
            ["HIGH", "HIGH", "MEDIUM", "LOW"]
        )

    # -----------------------------------------------------
    # TEST 5: SEVERITY SUMMARY
    # -----------------------------------------------------

    def test_severity_summary_counts_are_correct(self):

        validate_findings(self.sample_findings)

        summary = generate_severity_summary(
            self.sample_findings
        )

        self.assertEqual(summary["critical"], 0)
        self.assertEqual(summary["high"], 2)
        self.assertEqual(summary["medium"], 1)
        self.assertEqual(summary["low"], 1)

    # -----------------------------------------------------
    # TEST 6: BUILD REPORT
    # -----------------------------------------------------

    def test_assessment_report_structure(self):

        report = build_assessment_report(
            self.sample_findings
        )

        self.assertIn("report_metadata", report)
        self.assertIn("assessment_summary", report)
        self.assertIn("findings", report)

        self.assertEqual(
            report["assessment_summary"]["total_findings"],
            4
        )

        self.assertEqual(
            report["report_metadata"]["project_id"],
            PROJECT_ID
        )

    # -----------------------------------------------------
    # TEST 7: JSON REPORT
    # -----------------------------------------------------

    def test_json_report_is_generated(self):

        report = build_assessment_report(
            self.sample_findings
        )

        with patch(
            "security_report_generator.REPORT_DIRECTORY",
            self.report_directory
        ):

            report_path = generate_json_report(report)

        self.assertTrue(report_path.exists())

        with report_path.open(
            "r",
            encoding="utf-8"
        ) as report_file:

            saved_report = json.load(report_file)

        self.assertEqual(
            saved_report["assessment_summary"]["total_findings"],
            4
        )

    # -----------------------------------------------------
    # TEST 8: CSV REPORT
    # -----------------------------------------------------

    def test_csv_report_is_generated(self):

        with patch(
            "security_report_generator.REPORT_DIRECTORY",
            self.report_directory
        ):

            report_path = generate_csv_report(
                self.sample_findings
            )

        self.assertTrue(report_path.exists())

        with report_path.open(
            "r",
            encoding="utf-8-sig",
            newline=""
        ) as report_file:

            rows = list(
                csv.DictReader(report_file)
            )

        self.assertEqual(len(rows), 4)

        self.assertIn(
            "evidence",
            rows[0]
        )

        self.assertIn(
            "recommendation",
            rows[0]
        )

    # -----------------------------------------------------
    # TEST 9: EMPTY FINDINGS
    # -----------------------------------------------------

    def test_empty_findings_generate_empty_report(self):

        report = build_assessment_report([])

        self.assertEqual(
            report["assessment_summary"]["total_findings"],
            0
        )

        self.assertEqual(
            report["findings"],
            []
        )

    # -----------------------------------------------------
    # TEST 10: COMPLETE REPORT GENERATION
    # -----------------------------------------------------

    def test_all_reports_are_generated(self):

        with patch(
            "security_report_generator.REPORT_DIRECTORY",
            self.report_directory
        ):

            report = generate_assessment_reports(
                self.sample_findings
            )

        self.assertEqual(
            report["assessment_summary"]["total_findings"],
            4
        )

        self.assertTrue(
            (
                self.report_directory /
                "security_assessment_report.json"
            ).exists()
        )

        self.assertTrue(
            (
                self.report_directory /
                "security_findings.csv"
            ).exists()
        )


if __name__ == "__main__":

    unittest.main()
