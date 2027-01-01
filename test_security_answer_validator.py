import unittest

from knowledge_base.llm_integration import validate_security_answer


class TestSecurityAnswerValidator(unittest.TestCase):

    def test_detects_mitm_claim(self):
        result = validate_security_answer(
            "This firewall exposure could cause a man-in-the-middle attack.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_privilege_escalation(self):
        result = validate_security_answer(
            "This could lead to privilege escalation.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_data_exfiltration(self):
        result = validate_security_answer(
            "This could lead to data exfiltration.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_unauthorized_access(self):
        result = validate_security_answer(
            "This could allow unauthorized access to the VM.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_firewall_allow_confusion(self):
        result = validate_security_answer(
            "This rule blocks all traffic.",
            "What are the risks of an ALLOW rule using 0.0.0.0/0?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_firewall_deny_confusion(self):
        result = validate_security_answer(
            "This rule allows all traffic.",
            "What are the risks of a DENY rule using 0.0.0.0/0?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_unsupported_direction(self):
        result = validate_security_answer(
            "This rule permits incoming traffic.",
            "What are the risks of this firewall rule?"
        )
        self.assertFalse(result["is_valid"])

    def test_accepts_answer_without_detected_issues(self):
        result = validate_security_answer(
            "A broad source range increases exposure. "
            "The firewall action and direction must be verified.",
            "What are the risks?"
        )
        self.assertTrue(result["is_valid"])
        self.assertEqual(result["validation_issues"], [])

    def test_detects_firewall_bypass_claim(self):
        result = validate_security_answer(
            "An attacker could bypass the firewall.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_vpc_unauthorized_access(self):
        result = validate_security_answer(
            "An attacker could gain unauthorized access to the VPC network.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

    def test_detects_malicious_internet_traffic_claim(self):
        result = validate_security_answer(
            "An attacker could send malicious traffic from the internet.",
            "What are the risks?"
        )
        self.assertFalse(result["is_valid"])

if __name__ == "__main__":
    unittest.main()