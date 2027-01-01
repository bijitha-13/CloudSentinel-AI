
import unittest
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

from security_rule_engine import (
    assess_firewall_rule,
    inspect_iam_policy_changes,
    inspect_vm_instances,
    inspect_privileged_role_additions,
    inspect_service_account_token_activity,
    PROJECT_ID
)


class FakeLoggingClient:
    """Simulates Cloud Logging audit entries."""

    def __init__(self, entries):
        self.entries = entries

    def list_entries(self, **kwargs):
        return iter(self.entries)


def create_iam_audit_entry(action, role, member):
    """Create a simulated IAM policy change audit record."""

    payload = {
        "serviceData": {
            "policyDelta": {
                "bindingDeltas": [
                    {
                        "action": action,
                        "role": role,
                        "member": member
                    }
                ]
            }
        },
        "authenticationInfo": {
            "principalEmail": "security-admin@example.com"
        },
        "resourceName": (
            "projects/example-project/"
            "serviceAccounts/test-service-account"
        )
    }

    return SimpleNamespace(
        payload=payload,
        timestamp="2026-12-10T10:00:00Z"
    )


class TestPrivilegedIAMRoleDetection(unittest.TestCase):

    def get_findings(self, action, role, member):
        entry = create_iam_audit_entry(
            action, role, member
        )

        client = FakeLoggingClient([entry])
        findings = []

        inspect_privileged_role_additions(
            client, findings
        )

        return findings

    def test_owner_role_add_detected(self):
        findings = self.get_findings(
            "ADD",
            "roles/owner",
            "user:test@example.com"
        )

        self.assertIn(
            "LOG-002",
            [finding["rule_id"] for finding in findings]
        )

    def test_token_creator_role_add_detected(self):
        findings = self.get_findings(
            "ADD",
            "roles/iam.serviceAccountTokenCreator",
            "user:test@example.com"
        )

        self.assertIn(
            "LOG-002",
            [finding["rule_id"] for finding in findings]
        )

    def test_privileged_role_removal_not_detected(self):
        findings = self.get_findings(
            "REMOVE",
            "roles/owner",
            "user:test@example.com"
        )

        self.assertNotIn(
            "LOG-002",
            [finding["rule_id"] for finding in findings]
        )

    def test_ordinary_viewer_role_add_not_detected(self):
        findings = self.get_findings(
            "ADD",
            "roles/viewer",
            "user:test@example.com"
        )

        self.assertNotIn(
            "LOG-002",
            [finding["rule_id"] for finding in findings]
        )


def create_firewall_rule(
    name,
    source_ranges,
    protocols,
    logging_enabled=True,
    disabled=False
):
    """Create a simulated firewall rule for testing."""

    allowed = [
        SimpleNamespace(
            I_p_protocol=protocol,
            ports=ports
        )
        for protocol, ports in protocols
    ]

    return SimpleNamespace(
        name=name,
        direction="INGRESS",
        disabled=disabled,
        source_ranges=source_ranges,
        allowed=allowed,
        log_config=SimpleNamespace(
            enable=logging_enabled
        )
    )


class FakeInstancesClient:
    """Simulates aggregated Compute Engine VM responses."""

    def __init__(self, instances):
        self.instances = instances

    def aggregated_list(self, project):
        return [
            (
                "zones/asia-south1-a",
                SimpleNamespace(instances=self.instances)
            )
        ]


def create_vm(
    name,
    status="RUNNING",
    network="default",
    external_ip="203.0.113.25"
):
    """Create a simulated VM for unit testing."""

    network_url = (
        f"https://www.googleapis.com/compute/v1/projects/"
        f"{PROJECT_ID}/global/networks/{network}"
    )

    access_configs = []

    if external_ip:
        access_configs.append(
            SimpleNamespace(nat_i_p=external_ip)
        )

    network_interface = SimpleNamespace(
        network=network_url,
        access_configs=access_configs
    )

    return SimpleNamespace(
        name=name,
        status=status,
        network_interfaces=[network_interface]
    )


class TestVMExposureDetection(unittest.TestCase):

    def get_findings(self, vm):
        client = FakeInstancesClient([vm])
        findings = []

        inspect_vm_instances(client, findings)

        return findings

    def test_running_default_vm_with_external_ip_detected(self):
        vm = create_vm("test-public-vm")

        findings = self.get_findings(vm)

        self.assertIn(
            "VM-001",
            [finding["rule_id"] for finding in findings]
        )

    def test_vm_without_external_ip_not_detected(self):
        vm = create_vm(
            "test-private-vm",
            external_ip=None
        )

        findings = self.get_findings(vm)

        self.assertNotIn(
            "VM-001",
            [finding["rule_id"] for finding in findings]
        )

    def test_stopped_vm_not_detected(self):
        vm = create_vm(
            "test-stopped-vm",
            status="TERMINATED"
        )

        findings = self.get_findings(vm)

        self.assertNotIn(
            "VM-001",
            [finding["rule_id"] for finding in findings]
        )

    def test_vm_on_other_network_not_detected(self):
        vm = create_vm(
            "test-other-network-vm",
            network="custom-network"
        )

        findings = self.get_findings(vm)

        self.assertNotIn(
            "VM-001",
            [finding["rule_id"] for finding in findings]
        )


class TestSecurityRuleEngine(unittest.TestCase):

    def get_findings(self, rule):
        findings = []
        assess_firewall_rule(rule, findings)
        return [finding["rule_id"] for finding in findings]

    def test_public_ssh_detected(self):
        rule = create_firewall_rule(
            "test-ssh",
            ["0.0.0.0/0"],
            [("tcp", ["22"])]
        )

        self.assertIn("FW-001", self.get_findings(rule))

    def test_restricted_ssh_not_detected(self):
        rule = create_firewall_rule(
            "test-ssh-restricted",
            ["203.0.113.10/32"],
            [("tcp", ["22"])]
        )

        self.assertNotIn("FW-001", self.get_findings(rule))

    def test_public_rdp_detected(self):
        rule = create_firewall_rule(
            "test-rdp",
            ["0.0.0.0/0"],
            [("tcp", ["3389"])]
        )

        self.assertIn("FW-002", self.get_findings(rule))

    def test_restricted_rdp_not_detected(self):
        rule = create_firewall_rule(
            "test-rdp-restricted",
            ["203.0.113.10/32"],
            [("tcp", ["3389"])]
        )

        self.assertNotIn("FW-002", self.get_findings(rule))

    def test_broad_internal_access_detected(self):
        rule = create_firewall_rule(
            "test-internal",
            ["10.128.0.0/9"],
            [
                ("tcp", ["0-65535"]),
                ("udp", ["0-65535"])
            ]
        )

        self.assertIn("FW-003", self.get_findings(rule))

    def test_restricted_internal_ports_not_detected(self):
        rule = create_firewall_rule(
            "test-internal-restricted",
            ["10.128.0.0/9"],
            [
                ("tcp", ["443"]),
                ("udp", ["53"])
            ]
        )

        self.assertNotIn("FW-003", self.get_findings(rule))

    def test_public_icmp_detected(self):
        rule = create_firewall_rule(
            "test-icmp",
            ["0.0.0.0/0"],
            [("icmp", [])]
        )

        self.assertIn("FW-004", self.get_findings(rule))

    def test_firewall_logging_disabled_detected(self):
        rule = create_firewall_rule(
            "test-logging",
            ["10.128.0.0/9"],
            [("tcp", ["443"])],
            logging_enabled=False
        )

        self.assertIn("FW-005", self.get_findings(rule))

    def test_disabled_firewall_not_assessed(self):
        rule = create_firewall_rule(
            "test-disabled",
            ["0.0.0.0/0"],
            [("tcp", ["22"])],
            disabled=True
        )

        self.assertEqual([], self.get_findings(rule))


def create_token_audit_entry(actor, target, timestamp):

    return SimpleNamespace(
        payload={
            "authenticationInfo": {
                "principalEmail": actor
            },
            "request": {
                "name": (
                    f"projects/-/serviceAccounts/{target}"
                )
            }
        },
        resource=SimpleNamespace(
            labels={"email_id": target}
        ),
        timestamp=timestamp
    )


class TestServiceAccountTokenDetection(unittest.TestCase):

    TARGET = (
        "cloudsentinel-reader@"
        "example-project.iam.gserviceaccount.com"
    )

    ACTOR = "security-admin@example.com"

    def get_findings(self, entries):
        client = FakeLoggingClient(entries)
        findings = []

        inspect_service_account_token_activity(
            client,
            findings,
            threshold=5,
            window_minutes=10
        )

        return findings

    def test_five_events_within_ten_minutes_detected(self):

        now = datetime.now(timezone.utc)

        entries = [
            create_token_audit_entry(
                self.ACTOR,
                self.TARGET,
                now - timedelta(minutes=i)
            )
            for i in range(5)
        ]

        findings = self.get_findings(entries)

        self.assertIn(
            "LOG-003",
            [finding["rule_id"] for finding in findings]
        )

    def test_four_events_within_ten_minutes_not_detected(self):

        now = datetime.now(timezone.utc)

        entries = [
            create_token_audit_entry(
                self.ACTOR,
                self.TARGET,
                now - timedelta(minutes=i)
            )
            for i in range(4)
        ]

        findings = self.get_findings(entries)

        self.assertNotIn(
            "LOG-003",
            [finding["rule_id"] for finding in findings]
        )

    def test_five_spread_events_not_detected(self):

        now = datetime.now(timezone.utc)

        minutes = [0, 3, 6, 9, 12]

        entries = [
            create_token_audit_entry(
                self.ACTOR,
                self.TARGET,
                now - timedelta(minutes=i)
            )
            for i in minutes
        ]

        findings = self.get_findings(entries)

        self.assertNotIn(
            "LOG-003",
            [finding["rule_id"] for finding in findings]
        )

    def test_separate_actors_not_combined(self):

        now = datetime.now(timezone.utc)

        entries = []

        for actor in [
            "user-one@example.com",
            "user-two@example.com"
        ]:
            for i in range(3):
                entries.append(
                    create_token_audit_entry(
                        actor,
                        self.TARGET,
                        now - timedelta(minutes=i)
                    )
                )

        findings = self.get_findings(entries)

        self.assertNotIn(
            "LOG-003",
            [finding["rule_id"] for finding in findings]
        )


def create_iam_change_entry(method_name):
    """Create a simulated IAM audit event."""

    payload = {
        "methodName": method_name,
        "serviceName": "cloudresourcemanager.googleapis.com",
        "resourceName": f"projects/{PROJECT_ID}",
        "authenticationInfo": {
            "principalEmail": "security-admin@example.com"
        }
    }

    return SimpleNamespace(
        payload=payload,
        timestamp=datetime.now(timezone.utc)
    )


class TestIAMPolicyChangeDetection(unittest.TestCase):

    def get_findings(self, method_name):

        entry = create_iam_change_entry(method_name)
        client = FakeLoggingClient([entry])
        findings = []

        inspect_iam_policy_changes(client, findings)

        return findings

    def test_set_iam_policy_detected(self):

        findings = self.get_findings("SetIamPolicy")

        self.assertIn(
            "LOG-001",
            [finding["rule_id"] for finding in findings]
        )

    def test_unrelated_api_operation_not_detected(self):

        findings = self.get_findings("GetIamPolicy")

        self.assertNotIn(
            "LOG-001",
            [finding["rule_id"] for finding in findings]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
