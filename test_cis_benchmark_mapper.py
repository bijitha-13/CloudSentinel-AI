import unittest

from cis_benchmark_mapper import (
    CIS_MAPPINGS,
    build_cis_compliance_report,
    validate_control_assessments,
    get_mapped_findings
)


class TestCISBenchmarkMapper(unittest.TestCase):

    def setUp(self):

        self.findings = [

            {
                "rule_id": "FW-001",
                "title": "SSH allowed from all IPv4 addresses",
                "severity": "HIGH",
                "resource": "default-allow-ssh",
                "evidence": "Source: 0.0.0.0/0; TCP port 22",
                "recommendation": "Restrict SSH access."
            },

            {
                "rule_id": "FW-002",
                "title": "RDP allowed from all IPv4 addresses",
                "severity": "HIGH",
                "resource": "default-allow-rdp",
                "evidence": "Source: 0.0.0.0/0; TCP port 3389",
                "recommendation": "Restrict RDP access."
            },

            {
                "rule_id": "LOG-002",
                "title": "Privileged IAM role added",
                "severity": "HIGH",
                "resource": "reader-service-account",
                "evidence": "Token Creator role assigned.",
                "recommendation": "Verify authorization."
            },

            {
                "rule_id": "FW-004",
                "title": "ICMP allowed from all IPv4 addresses",
                "severity": "MEDIUM",
                "resource": "default-allow-icmp",
                "evidence": "Source: 0.0.0.0/0; ICMP",
                "recommendation": "Review ICMP access."
            }

        ]

    def test_cis_mapping_definitions_exist(self):

        self.assertIn("3.6", CIS_MAPPINGS)
        self.assertIn("3.7", CIS_MAPPINGS)
        self.assertIn("1.7", CIS_MAPPINGS)
        self.assertIn("4.9", CIS_MAPPINGS)

    def test_ssh_finding_maps_to_cis_3_6(self):

        mapped = get_mapped_findings(
            self.findings,
            ["FW-001"]
        )

        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["rule_id"], "FW-001")

    def test_rdp_finding_maps_to_cis_3_7(self):

        mapped = get_mapped_findings(
            self.findings,
            ["FW-002"]
        )

        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0]["rule_id"], "FW-002")

    def test_ssh_control_detected_as_fail(self):

        report = build_cis_compliance_report(
            self.findings
        )

        ssh = next(
            item for item in report["cis_recommendations"]
            if item["cis_recommendation_id"] == "3.6"
        )

        self.assertEqual(ssh["status"], "FAIL")

    def test_rdp_control_detected_as_fail(self):

        report = build_cis_compliance_report(
            self.findings
        )

        rdp = next(
            item for item in report["cis_recommendations"]
            if item["cis_recommendation_id"] == "3.7"
        )

        self.assertEqual(rdp["status"], "FAIL")

    def test_iam_role_assignment_requires_manual_review(self):

        report = build_cis_compliance_report(
            self.findings
        )

        iam = next(
            item for item in report["cis_recommendations"]
            if item["cis_recommendation_id"] == "1.7"
        )

        self.assertEqual(
            iam["status"],
            "MANUAL_REVIEW"
        )

    def test_unmapped_finding_is_preserved(self):

        report = build_cis_compliance_report(
            self.findings
        )

        unmapped_ids = [
            item["rule_id"]
            for item in report["unmapped_findings"]
        ]

        self.assertIn("FW-004", unmapped_ids)

    def test_no_vm_finding_is_not_assessed(self):

        report = build_cis_compliance_report(
            self.findings
        )

        vm = next(
            item for item in report["cis_recommendations"]
            if item["cis_recommendation_id"] == "4.9"
        )

        self.assertEqual(
            vm["status"],
            "NOT_ASSESSED"
        )

    def test_manual_pass_assessment(self):

        assessments = {
            "1.7": {
                "status": "PASS",
                "evidence": "No matching direct project-level bindings.",
                "assessment_method": "Google Cloud CLI"
            }
        }

        report = build_cis_compliance_report(
            self.findings,
            assessments
        )

        iam = next(
            item for item in report["cis_recommendations"]
            if item["cis_recommendation_id"] == "1.7"
        )

        self.assertEqual(iam["status"], "PASS")

    def test_invalid_status_is_rejected(self):

        assessments = {
            "3.6": {
                "status": "UNKNOWN",
                "evidence": "Test"
            }
        }

        with self.assertRaises(ValueError):

            validate_control_assessments(
                assessments
            )

    def test_unknown_cis_id_is_rejected(self):

        assessments = {
            "99.99": {
                "status": "PASS",
                "evidence": "Test"
            }
        }

        with self.assertRaises(ValueError):

            validate_control_assessments(
                assessments
            )

    def test_report_contains_metadata(self):

        report = build_cis_compliance_report(
            self.findings
        )

        metadata = report["report_metadata"]

        self.assertEqual(
            metadata["benchmark_version"],
            "5.0.1"
        )

        self.assertEqual(
            metadata["assessment_task"],
            "Task 5.11"
        )

    def test_report_summary_counts_recommendations(self):

        report = build_cis_compliance_report(
            self.findings
        )

        summary = report["compliance_summary"]

        self.assertEqual(
            summary["total_cis_recommendations"],
            4
        )

        self.assertEqual(
            summary["fail"],
            2
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)