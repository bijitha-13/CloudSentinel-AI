
import unittest

from finding_deduplicator import (
    generate_finding_fingerprint,
    deduplicate_findings
)


class TestFindingDeduplicator(unittest.TestCase):

    def setUp(self):

        self.finding = {
            "rule_id": "FW-001",
            "title": "Public SSH access detected",
            "severity": "HIGH",
            "resource": "default-allow-ssh",
            "evidence": "Source: 0.0.0.0/0, TCP port 22",
            "recommendation": "Restrict SSH access."
        }

    def test_identical_findings_have_same_fingerprint(self):
        duplicate = self.finding.copy()

        self.assertEqual(
            generate_finding_fingerprint(self.finding),
            generate_finding_fingerprint(duplicate)
        )

    def test_different_resources_have_different_fingerprints(self):
        different = self.finding.copy()
        different["resource"] = "another-firewall-rule"

        self.assertNotEqual(
            generate_finding_fingerprint(self.finding),
            generate_finding_fingerprint(different)
        )

    def test_different_evidence_has_different_fingerprint(self):
        different = self.finding.copy()
        different["evidence"] = "Source: 192.168.1.0/24, TCP port 22"

        self.assertNotEqual(
            generate_finding_fingerprint(self.finding),
            generate_finding_fingerprint(different)
        )

    def test_different_rule_ids_have_different_fingerprints(self):
        different = self.finding.copy()
        different["rule_id"] = "FW-002"

        self.assertNotEqual(
            generate_finding_fingerprint(self.finding),
            generate_finding_fingerprint(different)
        )

    def test_whitespace_differences_are_normalized(self):
        different = self.finding.copy()
        different["evidence"] = "Source:   0.0.0.0/0,   TCP port 22"

        self.assertEqual(
            generate_finding_fingerprint(self.finding),
            generate_finding_fingerprint(different)
        )

    def test_duplicate_findings_are_removed(self):
        findings = [
            self.finding,
            self.finding.copy()
        ]

        unique, duplicate_count = deduplicate_findings(findings)

        self.assertEqual(len(unique), 1)
        self.assertEqual(duplicate_count, 1)

    def test_unique_findings_are_preserved(self):
        second = self.finding.copy()
        second["resource"] = "another-firewall-rule"

        unique, duplicate_count = deduplicate_findings(
            [self.finding, second]
        )

        self.assertEqual(len(unique), 2)
        self.assertEqual(duplicate_count, 0)

    def test_different_audit_events_are_preserved(self):
        first_event = self.finding.copy()
        first_event["rule_id"] = "LOG-001"
        first_event["resource"] = "project/example-project"
        first_event["evidence"] = (
            "SetIamPolicy event at 2026-12-08T10:00:00Z"
        )

        second_event = first_event.copy()
        second_event["evidence"] = (
            "SetIamPolicy event at 2026-12-08T11:00:00Z"
        )

        unique, duplicate_count = deduplicate_findings(
            [first_event, second_event]
        )

        self.assertEqual(len(unique), 2)
        self.assertEqual(duplicate_count, 0)

    def test_empty_findings_list(self):
        unique, duplicate_count = deduplicate_findings([])

        self.assertEqual(unique, [])
        self.assertEqual(duplicate_count, 0)

    def test_invalid_findings_input(self):
        with self.assertRaises(TypeError):
            deduplicate_findings("not a list")

    def test_missing_identity_field(self):
        invalid = self.finding.copy()
        del invalid["evidence"]

        with self.assertRaises(ValueError):
            generate_finding_fingerprint(invalid)


if __name__ == "__main__":
    unittest.main()
