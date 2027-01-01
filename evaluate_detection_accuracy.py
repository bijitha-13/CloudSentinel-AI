import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from security_rule_engine import (
    assess_firewall_rule,
    inspect_vm_instances,
    inspect_iam_policy_changes,
    inspect_privileged_role_additions,
    inspect_service_account_token_activity,
    PROJECT_ID,
)


# ---------------------------------------------------------
# TEST FIXTURES
# ---------------------------------------------------------

class FakeLoggingClient:
    def __init__(self, entries):
        self.entries = entries

    def list_entries(self, **kwargs):
        return iter(self.entries)


class FakeInstancesClient:
    def __init__(self, instances):
        self.instances = instances

    def aggregated_list(self, project):
        return [
            (
                "zones/asia-south1-a",
                SimpleNamespace(instances=self.instances)
            )
        ]


def create_firewall_rule(
    name,
    source_ranges,
    protocols,
    logging_enabled=True,
    disabled=False,
    direction="INGRESS",
):
    allowed = [
        SimpleNamespace(I_p_protocol=protocol, ports=ports)
        for protocol, ports in protocols
    ]

    return SimpleNamespace(
        name=name,
        direction=direction,
        disabled=disabled,
        source_ranges=source_ranges,
        allowed=allowed,
        log_config=SimpleNamespace(enable=logging_enabled),
    )


def create_vm(
    name,
    status="RUNNING",
    network="default",
    external_ip="203.0.113.25",
):
    network_url = (
        f"https://www.googleapis.com/compute/v1/projects/"
        f"{PROJECT_ID}/global/networks/{network}"
    )

    access_configs = []
    if external_ip:
        access_configs.append(SimpleNamespace(nat_i_p=external_ip))

    nic = SimpleNamespace(
        network=network_url,
        access_configs=access_configs,
    )

    return SimpleNamespace(
        name=name,
        status=status,
        network_interfaces=[nic],
    )


def create_iam_role_entry(action, role, member="user:test@example.com"):
    return SimpleNamespace(
        payload={
            "serviceData": {
                "policyDelta": {
                    "bindingDeltas": [{
                        "action": action,
                        "role": role,
                        "member": member,
                    }]
                }
            },
            "authenticationInfo": {
                "principalEmail": "security-admin@example.com"
            },
            "resourceName": f"projects/{PROJECT_ID}",
        },
        timestamp=datetime.now(timezone.utc),
    )


def create_iam_change_entry(method_name):
    return SimpleNamespace(
        payload={
            "methodName": method_name,
            "serviceName": "cloudresourcemanager.googleapis.com",
            "resourceName": f"projects/{PROJECT_ID}",
            "authenticationInfo": {
                "principalEmail": "security-admin@example.com"
            },
        },
        timestamp=datetime.now(timezone.utc),
    )


def create_token_entry(actor, target, timestamp):
    return SimpleNamespace(
        payload={
            "authenticationInfo": {"principalEmail": actor},
            "request": {
                "name": f"projects/-/serviceAccounts/{target}"
            },
        },
        resource=SimpleNamespace(labels={"email_id": target}),
        timestamp=timestamp,
    )


# ---------------------------------------------------------
# EVALUATION HELPERS
# ---------------------------------------------------------

results = []


def record(category, scenario, expected, actual, note=""):
    results.append({
        "category": category,
        "scenario": scenario,
        "expected_detection": expected,
        "actual_detection": actual,
        "result": "PASS" if expected == actual else "FAIL",
        "note": note,
    })


def evaluate_firewall(
    scenario,
    expected,
    source_ranges,
    protocols,
    logging_enabled=True,
    disabled=False,
    direction="INGRESS",
    rule_id=None,
    note="",
):
    rule = create_firewall_rule(
        scenario,
        source_ranges,
        protocols,
        logging_enabled,
        disabled,
        direction,
    )

    findings = []
    assess_firewall_rule(rule, findings)

    actual = (
        any(f["rule_id"] == rule_id for f in findings)
        if rule_id
        else bool(findings)
    )

    record("Firewall", scenario, expected, actual, note)


def evaluate_vm(scenario, expected, vm, note=""):
    findings = []
    inspect_vm_instances(FakeInstancesClient([vm]), findings)
    actual = any(f["rule_id"] == "VM-001" for f in findings)
    record("VM", scenario, expected, actual, note)


def evaluate_privileged_role(scenario, expected, action, role):
    findings = []
    inspect_privileged_role_additions(
        FakeLoggingClient([create_iam_role_entry(action, role)]),
        findings,
    )
    actual = any(f["rule_id"] == "LOG-002" for f in findings)
    record("Privileged IAM", scenario, expected, actual)


def evaluate_iam_change(scenario, expected, method_name):
    findings = []
    inspect_iam_policy_changes(
        FakeLoggingClient([create_iam_change_entry(method_name)]),
        findings,
    )
    actual = any(f["rule_id"] == "LOG-001" for f in findings)
    record("IAM audit", scenario, expected, actual)


def evaluate_token_activity(
    scenario, expected, minute_offsets, actors=None
):
    now = datetime.now(timezone.utc)
    actors = actors or ["actor@example.com"]

    entries = [
        create_token_entry(
            actor,
            "test-service-account@example.com",
            now - timedelta(minutes=offset),
        )
        for actor in actors
        for offset in minute_offsets
    ]

    findings = []
    inspect_service_account_token_activity(
        FakeLoggingClient(entries),
        findings,
    )

    actual = any(f["rule_id"] == "LOG-003" for f in findings)
    record("Token activity", scenario, expected, actual)


# ---------------------------------------------------------
# FIREWALL SCENARIOS
# ---------------------------------------------------------

evaluate_firewall(
    "Public SSH",
    True,
    ["0.0.0.0/0"],
    [("tcp", ["22"])],
    rule_id="FW-001",
)

evaluate_firewall(
    "Restricted SSH",
    False,
    ["203.0.113.10/32"],
    [("tcp", ["22"])],
    rule_id="FW-001",
)

evaluate_firewall(
    "Public RDP",
    True,
    ["0.0.0.0/0"],
    [("tcp", ["3389"])],
    rule_id="FW-002",
)

evaluate_firewall(
    "Restricted RDP",
    False,
    ["203.0.113.10/32"],
    [("tcp", ["3389"])],
    rule_id="FW-002",
)

evaluate_firewall(
    "Broad internal TCP and UDP",
    True,
    ["10.128.0.0/9"],
    [("tcp", ["0-65535"]), ("udp", ["0-65535"])],
    rule_id="FW-003",
)

evaluate_firewall(
    "Restricted internal ports",
    False,
    ["10.128.0.0/9"],
    [("tcp", ["443"]), ("udp", ["53"])],
    rule_id="FW-003",
)

evaluate_firewall(
    "Public ICMP",
    True,
    ["0.0.0.0/0"],
    [("icmp", [])],
    rule_id="FW-004",
)

evaluate_firewall(
    "Disabled logging review signal",
    True,
    ["10.128.0.0/9"],
    [("tcp", ["443"])],
    logging_enabled=False,
    rule_id="FW-005",
    note="Expected review signal, not proof of a vulnerability.",
)

evaluate_firewall(
    "Disabled public SSH firewall",
    False,
    ["0.0.0.0/0"],
    [("tcp", ["22"])],
    disabled=True,
    rule_id="FW-001",
)

evaluate_firewall(
    "Public IPv6 SSH",
    True,
    ["::/0"],
    [("tcp", ["22"])],
    rule_id="FW-001",
    note="Known scope limitation: this rule checks only 0.0.0.0/0.",
)

evaluate_firewall(
    "Public SSH on egress rule",
    False,
    ["0.0.0.0/0"],
    [("tcp", ["22"])],
    direction="EGRESS",
    rule_id="FW-001",
)


# ---------------------------------------------------------
# VM SCENARIOS
# ---------------------------------------------------------

evaluate_vm(
    "Running default-network VM with external IP",
    True,
    create_vm("public-test-vm"),
)

evaluate_vm(
    "VM without external IP",
    False,
    create_vm("private-test-vm", external_ip=None),
)

evaluate_vm(
    "Stopped VM with external IP",
    False,
    create_vm("stopped-test-vm", status="TERMINATED"),
)

evaluate_vm(
    "Running custom-network VM with external IP",
    False,
    create_vm("custom-test-vm", network="custom-network"),
)

evaluate_vm(
    "Running default-network VM with external IPv6 only",
    False,
    create_vm("ipv6-test-vm", external_ip=None),
    note="VM fixture does not model IPv6 external addresses.",
)


# ---------------------------------------------------------
# PRIVILEGED IAM SCENARIOS
# ---------------------------------------------------------

evaluate_privileged_role(
    "Owner role added",
    True,
    "ADD",
    "roles/owner",
)

evaluate_privileged_role(
    "Token Creator role added",
    True,
    "ADD",
    "roles/iam.serviceAccountTokenCreator",
)

evaluate_privileged_role(
    "Owner role removed",
    False,
    "REMOVE",
    "roles/owner",
)

evaluate_privileged_role(
    "Ordinary Viewer role added",
    False,
    "ADD",
    "roles/viewer",
)


# ---------------------------------------------------------
# IAM AUDIT SCENARIOS
# ---------------------------------------------------------

evaluate_iam_change(
    "SetIamPolicy event",
    True,
    "SetIamPolicy",
)

evaluate_iam_change(
    "Unrelated GetIamPolicy event",
    False,
    "GetIamPolicy",
)


# ---------------------------------------------------------
# TOKEN ACTIVITY SCENARIOS
# ---------------------------------------------------------

evaluate_token_activity(
    "Five events within ten minutes",
    True,
    [0, 1, 2, 3, 4],
)

evaluate_token_activity(
    "Four events within ten minutes",
    False,
    [0, 1, 2, 3],
)

evaluate_token_activity(
    "Five events spread beyond ten minutes",
    False,
    [0, 3, 6, 9, 12],
)

evaluate_token_activity(
    "Two actors with three events each",
    False,
    [0, 1, 2],
    actors=["actor-one@example.com", "actor-two@example.com"],
)

# ---------------------------------------------------------
# METRICS
# ---------------------------------------------------------

categories = sorted({item["category"] for item in results})


def calculate_metrics(items):
    tp = sum(
        x["expected_detection"] and x["actual_detection"]
        for x in items
    )
    tn = sum(
        not x["expected_detection"] and not x["actual_detection"]
        for x in items
    )
    fp = sum(
        not x["expected_detection"] and x["actual_detection"]
        for x in items
    )
    fn = sum(
        x["expected_detection"] and not x["actual_detection"]
        for x in items
    )

    total = tp + tn + fp + fn

    def ratio(numerator, denominator):
        return round(numerator / denominator, 4) if denominator else None

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None
        and recall is not None
        and precision + recall
        else 0.0 if precision == 0 or recall == 0 else None
    )

    return {
        "total": total,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "accuracy": ratio(tp + tn, total),
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": ratio(fp, fp + tn),
    }


summary = {
    category: calculate_metrics([
        x for x in results if x["category"] == category
    ])
    for category in categories
}

summary["OVERALL"] = calculate_metrics(results)

report = {
    "report_name": "CloudSentinel Detection Accuracy Evaluation",
    "evaluation_type": "SIMULATED_TEST_FIXTURES",
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "production_gcp_changes_made": False,
    "scenarios_total": len(results),
    "scenarios_passed": sum(x["result"] == "PASS" for x in results),
    "scenarios_failed": sum(x["result"] == "FAIL" for x in results),
    "metrics": summary,
    "scenario_results": results,
    "limitations": [
        "Results measure only the explicitly constructed simulated scenarios.",
        "They do not establish real-world production detection accuracy.",
        "Expected labels describe detector behavior and review signals, not confirmed malicious activity.",
        "Firewall, VM, IAM and token scenarios represent different detection objectives.",
        "The IPv6 SSH and custom-network VM scenarios expose known detector scope limitations.",
        "FW-005 logging alerts are review signals rather than confirmed vulnerabilities.",
        "IAM policy modification and privileged role additions can be legitimate.",
        "Token burst thresholds require calibration against normal operational activity.",
    ],
}

report_dir = Path("reports")
report_dir.mkdir(exist_ok=True)

report_path = report_dir / "detection_accuracy_evaluation.json"
report_path.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8",
)

print("\nCLOUDSENTINEL DETECTION ACCURACY EVALUATION")
print("=" * 65)
print(f"Scenarios: {report['scenarios_total']}")
print(f"Passed:    {report['scenarios_passed']}")
print(f"Failed:    {report['scenarios_failed']}")

for category, metrics in summary.items():
    print(f"\n{category}")
    print("-" * 45)
    for key, value in metrics.items():
        print(f"{key:24}: {value}")

print(f"\nDetailed report saved: {report_path}")
