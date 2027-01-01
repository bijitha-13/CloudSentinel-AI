
import unittest

from security_rule_engine import (
    VALID_SEVERITIES,
    add_finding,
    print_findings
)


class TestSecuritySeverity(unittest.TestCase):

    def setUp(self):
        self.findings = []

    def test_four_valid_severity_levels_exist(self):

        self.assertEqual(
            VALID_SEVERITIES,
            {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        )

    def test_all_valid_severities_are_accepted(self):

        for severity in VALID_SEVERITIES:

            add_finding(
                self.findings,
                "TEST-001",
                "Test finding",
                severity,
                "test-resource",
                "Test evidence",
                "Test recommendation"
            )

        self.assertEqual(len(self.findings), 4)

    def test_lowercase_severity_is_normalized(self):

        add_finding(
            self.findings,
            "TEST-002",
            "Lowercase severity test",
            "high",
            "test-resource",
            "Test evidence",
            "Test recommendation"
        )

        self.assertEqual(
            self.findings[0]["severity"],
            "HIGH"
        )

    def test_invalid_severity_is_rejected(self):

        with self.assertRaises(ValueError):

            add_finding(
                self.findings,
                "TEST-003",
                "Invalid severity test",
                "REVIEW",
                "test-resource",
                "Test evidence",
                "Test recommendation"
            )

    def test_findings_are_sorted_by_severity(self):

        add_finding(
            self.findings, "TEST-LOW", "Low finding",
            "LOW", "resource", "evidence", "recommendation"
        )

        add_finding(
            self.findings, "TEST-CRITICAL", "Critical finding",
            "CRITICAL", "resource", "evidence", "recommendation"
        )

        add_finding(
            self.findings, "TEST-MEDIUM", "Medium finding",
            "MEDIUM", "resource", "evidence", "recommendation"
        )

        add_finding(
            self.findings, "TEST-HIGH", "High finding",
            "HIGH", "resource", "evidence", "recommendation"
        )

        # Capture print output.
        import io
        from contextlib import redirect_stdout

        output = io.StringIO()

        with redirect_stdout(output):
            print_findings(self.findings)

        displayed = output.getvalue()

        critical_position = displayed.index("TEST-CRITICAL")
        high_position = displayed.index("TEST-HIGH")
        medium_position = displayed.index("TEST-MEDIUM")
        low_position = displayed.index("TEST-LOW")

        self.assertLess(critical_position, high_position)
        self.assertLess(high_position, medium_position)
        self.assertLess(medium_position, low_position)

    def test_severity_summary_counts_are_correct(self):

        severities = ["HIGH", "HIGH", "MEDIUM", "LOW"]

        for index, severity in enumerate(severities):

            add_finding(
                self.findings,
                f"TEST-{index}",
                "Summary test",
                severity,
                "resource",
                "evidence",
                "recommendation"
            )

        import io
        from contextlib import redirect_stdout

        output = io.StringIO()

        with redirect_stdout(output):
            print_findings(self.findings)

        displayed = output.getvalue()

        self.assertIn("CRITICAL: 0", displayed)
        self.assertIn("HIGH: 2", displayed)
        self.assertIn("MEDIUM: 1", displayed)
        self.assertIn("LOW: 1", displayed)
        self.assertIn("Total findings: 4", displayed)

    def test_empty_findings_are_handled(self):

        import io
        from contextlib import redirect_stdout

        output = io.StringIO()

        with redirect_stdout(output):
            print_findings([])

        displayed = output.getvalue()

        self.assertIn("No security findings detected", displayed)
        self.assertIn("CRITICAL: 0", displayed)
        self.assertIn("Total findings: 0", displayed)


if __name__ == "__main__":
    unittest.main()
