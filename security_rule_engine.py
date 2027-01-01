
import google.auth
from google.cloud import compute_v1
from google.api_core.exceptions import Forbidden, GoogleAPICallError
from google.cloud import logging_v2
from datetime import datetime, timedelta, timezone
from collections import defaultdict, deque

from security_report_generator import generate_assessment_reports
from cis_benchmark_mapper import generate_cis_compliance_report
from finding_deduplicator import deduplicate_findings


from project_config import PROJECT_ID
PUBLIC_IP_RANGE = "0.0.0.0/0"
INTERNAL_RANGE = "10.128.0.0/9"


# ---------------------------------------------------------
# TASK 5.9: VALID SECURITY SEVERITY LEVELS
# ---------------------------------------------------------

VALID_SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW"
}


def add_finding(findings, rule_id, title, severity,
                resource, evidence, recommendation):

    severity = severity.upper()

    if severity not in VALID_SEVERITIES:
        raise ValueError(
            f"Invalid severity '{severity}' for rule {rule_id}. "
            f"Allowed values: {sorted(VALID_SEVERITIES)}"
        )

    findings.append({
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "resource": resource,
        "evidence": evidence,
        "recommendation": recommendation
    })


# ---------------------------------------------------------
# FIREWALL SECURITY DETECTION FUNCTIONS
# ---------------------------------------------------------

def is_enabled_ingress_allow(rule):
    return (
        not rule.disabled
        and rule.direction == "INGRESS"
        and bool(rule.allowed)
    )


def protocol_allows_port(rule, protocol, port):

    for item in rule.allowed:

        current_protocol = item.I_p_protocol.lower()

        if current_protocol not in (protocol, "all"):
            continue

        ports = list(item.ports)

        # No port restriction means all ports for this protocol.
        if not ports:
            return True

        for port_range in ports:

            if port_range == str(port):
                return True

            if "-" in port_range:
                try:
                    start, end = map(int, port_range.split("-"))

                    if start <= port <= end:
                        return True

                except ValueError:
                    continue

    return False


def protocol_allows_all_ports(rule, protocol):

    for item in rule.allowed:

        current_protocol = item.I_p_protocol.lower()

        if current_protocol not in (protocol, "all"):
            continue

        ports = list(item.ports)

        if not ports or "0-65535" in ports:
            return True

    return False


def assess_firewall_rule(rule, findings):

    if not is_enabled_ingress_allow(rule):
        return

    source_ranges = list(rule.source_ranges)

    # FW-001: Public SSH access
    if (
        PUBLIC_IP_RANGE in source_ranges
        and protocol_allows_port(rule, "tcp", 22)
    ):
        add_finding(
            findings,
            "FW-001",
            "SSH allowed from all IPv4 addresses",
            "HIGH",
            rule.name,
            f"Source: {source_ranges}; TCP port 22",
            "Restrict SSH access to trusted IP ranges "
            "or use controlled administrative access."
        )

    # FW-002: Public RDP access
    if (
        PUBLIC_IP_RANGE in source_ranges
        and protocol_allows_port(rule, "tcp", 3389)
    ):
        add_finding(
            findings,
            "FW-002",
            "RDP allowed from all IPv4 addresses",
            "HIGH",
            rule.name,
            f"Source: {source_ranges}; TCP port 3389",
            "Restrict RDP access to approved administrative "
            "IP ranges or secure access paths."
        )

    # FW-003: Broad internal network access
    if (
        INTERNAL_RANGE in source_ranges
        and protocol_allows_all_ports(rule, "tcp")
        and protocol_allows_all_ports(rule, "udp")
    ):
        add_finding(
            findings,
            "FW-003",
            "Broad internal TCP and UDP access",
            "MEDIUM",
            rule.name,
            f"Source: {INTERNAL_RANGE}; all TCP and UDP ports",
            "Restrict internal communication to "
            "required protocols and ports."
        )

    # FW-004: Public ICMP access
    icmp_allowed = any(
        item.I_p_protocol.lower() in ("icmp", "all")
        for item in rule.allowed
    )

    if PUBLIC_IP_RANGE in source_ranges and icmp_allowed:
        add_finding(
            findings,
            "FW-004",
            "ICMP allowed from all IPv4 addresses",
            "MEDIUM",
            rule.name,
            f"Source: {source_ranges}; ICMP",
            "Review whether unrestricted ICMP access "
            "is required."
        )

    # FW-005: Firewall logging disabled
    logging_enabled = (
        rule.log_config.enable
        if rule.log_config
        else False
    )

    if not logging_enabled:
        add_finding(
            findings,
            "FW-005",
            "Firewall logging disabled",
            "LOW",
            rule.name,
            "Firewall logging is disabled.",
            "Evaluate whether firewall logging should "
            "be enabled for security visibility."
        )


# ---------------------------------------------------------
# VM EXPOSURE ASSESSMENT
# ---------------------------------------------------------

def inspect_vm_instances(instances_client, findings):

    print("\nVM INSTANCE EXPOSURE ASSESSMENT")
    print("=" * 65)

    total_vms = 0
    default_network_vms = 0
    potentially_exposed_vms = 0

    try:

        # Retrieve VM instances across all zones.
        for scope, scoped_instances in instances_client.aggregated_list(
            project=PROJECT_ID
        ):

            zone = scope.rsplit("/", 1)[-1]
            instances = scoped_instances.instances or []

            for instance in instances:

                total_vms += 1
                has_default_network = False
                external_ips = []

                print("-" * 65)
                print(f"VM Name: {instance.name}")
                print(f"Zone: {zone}")
                print(f"Status: {instance.status}")

                # Inspect each network interface.
                for nic in instance.network_interfaces:

                    network_url = nic.network or ""
                    network_name = network_url.rsplit("/", 1)[-1]

                    print(f"Network: {network_name}")

                    if network_name == "default":

                        has_default_network = True

                        # Check for external IP addresses.
                        for config in nic.access_configs:

                            external_ip = getattr(
                                config, "nat_i_p", None
                            )

                            if external_ip:
                                external_ips.append(external_ip)

                print(f"External IPs: {external_ips}")

                if has_default_network:
                    default_network_vms += 1

                # Detect a running VM with an external IP
                # on the default VPC network.
                if (
                    instance.status == "RUNNING"
                    and has_default_network
                    and external_ips
                ):

                    potentially_exposed_vms += 1

                    add_finding(
                        findings,
                        "VM-001",
                        "Running VM on default network "
                        "has an external IP",
                        "HIGH",
                        instance.name,
                        (
                            f"Zone: {zone}; "
                            f"Network: default; "
                            f"External IPs: {external_ips}"
                        ),
                        (
                            "Review applicable firewall policies "
                            "and restrict unnecessary public access. "
                            "Validate the required administrative "
                            "access paths."
                        )
                    )

                    print(
                        "Assessment: Potential public exposure detected."
                    )

                elif has_default_network and external_ips:

                    print(
                        "Assessment: External IP found, "
                        "but VM is not currently running."
                    )

                else:

                    print(
                        "Assessment: No matching public exposure "
                        "condition detected."
                    )

        print("\nVM DISCOVERY SUMMARY")
        print(f"Total VMs discovered: {total_vms}")
        print(f"VMs on default network: {default_network_vms}")

        print(
            "Potentially exposed running VMs: "
            f"{potentially_exposed_vms}"
        )

        if total_vms == 0:
            print("No VM instances discovered in this project.")

    except Forbidden as error:

        print("\nPERMISSION ERROR DURING VM ASSESSMENT:")
        print(error)

    except GoogleAPICallError as error:

        print("\nGOOGLE CLOUD API ERROR DURING VM ASSESSMENT:")
        print(error)


# ---------------------------------------------------------
# LOG-001: IAM POLICY MODIFICATION DETECTION
# ---------------------------------------------------------

def inspect_iam_policy_changes(logging_client, findings):

    print("\nIAM POLICY CHANGE DETECTION")
    print("=" * 65)

    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    cutoff_text = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    log_name = (
        f"projects/{PROJECT_ID}/logs/"
        "cloudaudit.googleapis.com%2Factivity"
    )

    filter_expression = (
        f'logName="{log_name}" '
        f'AND timestamp >= "{cutoff_text}" '
        'AND ('
        'protoPayload.methodName="SetIamPolicy" '
        'OR '
        'protoPayload.methodName="google.iam.admin.v1.SetIAMPolicy"'
        ')'
    )

    try:

        entries = list(
            logging_client.list_entries(
                filter_=filter_expression,
                order_by="timestamp desc",
                max_results=20,
                page_size=20
            )
        )

        print(
            f"IAM policy change events retrieved: {len(entries)}"
        )

        detected = 0

        for entry in entries:

            payload = entry.payload

            if not isinstance(payload, dict):
                continue

            method_name = str(
                payload.get("methodName", "")
            )

            # Accept IAM policy modification methods only.
            if not method_name.lower().endswith("setiampolicy"):
                continue

            authentication_info = payload.get(
                "authenticationInfo", {}
            )

            principal = authentication_info.get(
                "principalEmail", "Unknown"
            )

            service_name = payload.get(
                "serviceName", "Unknown"
            )

            resource_name = payload.get(
                "resourceName", "Unknown"
            )

            add_finding(
                findings,
                "LOG-001",
                "IAM policy modification recorded",
                "MEDIUM",
                resource_name,
                (
                    f"Method: {method_name}; "
                    f"Principal: {principal}; "
                    f"Service: {service_name}; "
                    f"Timestamp: {entry.timestamp}"
                ),
                (
                    "Verify that this IAM policy modification "
                    "was authorized and approved. Review changes "
                    "to privileged roles and service account access."
                )
            )

            detected += 1

            print("-" * 65)
            print(f"Method: {method_name}")
            print(f"Principal: {principal}")
            print(f"Resource: {resource_name}")
            print(f"Timestamp: {entry.timestamp}")
            print("Detection: LOG-001 generated.")

        print(
            f"\nIAM policy modifications detected: {detected}"
        )

    except Forbidden as error:

        print("\nPERMISSION DENIED:")
        print(error)

    except GoogleAPICallError as error:

        print("\nGOOGLE CLOUD API ERROR:")
        print(error)


# ---------------------------------------------------------
# LOG-002: PRIVILEGED IAM ROLE ADDITION DETECTION
# ---------------------------------------------------------

SENSITIVE_IAM_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.serviceAccountTokenCreator",
    "roles/resourcemanager.projectIamAdmin"
}


def inspect_privileged_role_additions(logging_client, findings):

    print("\nPRIVILEGED IAM ROLE ADDITION DETECTION")
    print("=" * 65)

    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    cutoff_text = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    log_name = (
        f"projects/{PROJECT_ID}/logs/"
        "cloudaudit.googleapis.com%2Factivity"
    )

    filter_expression = (
        f'logName="{log_name}" '
        'AND protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" '
        f'AND timestamp >= "{cutoff_text}"'
    )

    try:

        entries = list(
            logging_client.list_entries(
                filter_=filter_expression,
                order_by="timestamp desc",
                max_results=100,
                page_size=100
            )
        )

        print(
            f"IAM policy addition events retrieved: {len(entries)}"
        )

        detections = 0

        for entry in entries:

            payload = entry.payload

            if not isinstance(payload, dict):
                continue

            service_data = payload.get("serviceData", {})
            policy_delta = service_data.get("policyDelta", {})
            binding_deltas = policy_delta.get("bindingDeltas", [])

            actor = payload.get(
                "authenticationInfo", {}
            ).get("principalEmail", "Unknown")

            resource = payload.get(
                "resourceName", "Unknown"
            )

            for delta in binding_deltas:

                action = delta.get("action", "").upper()
                role = delta.get("role", "")
                member = delta.get("member", "Unknown")

                if (
                    action == "ADD"
                    and role in SENSITIVE_IAM_ROLES
                ):

                    detections += 1

                    add_finding(
                        findings,
                        "LOG-002",
                        f"Privileged IAM role added: {role}",
                        "HIGH",
                        resource,
                        (
                            f"Action: {action}; "
                            f"Role: {role}; "
                            f"Member: {member}; "
                            f"Actor: {actor}; "
                            f"Timestamp: {entry.timestamp}"
                        ),
                        (
                            "Verify that this privileged role "
                            "assignment was authorized. Confirm "
                            "the business justification, target "
                            "resource and assigned identity."
                        )
                    )

                    print("-" * 65)
                    print(f"Action: {action}")
                    print(f"Role: {role}")
                    print(f"Member: {member}")
                    print(f"Actor: {actor}")
                    print(f"Resource: {resource}")
                    print("Detection: LOG-002 generated.")

        print(
            "\nPrivileged role additions detected:",
            detections
        )

    except Forbidden as error:

        print("\nPERMISSION DENIED:")
        print(error)

    except GoogleAPICallError as error:

        print("\nGOOGLE CLOUD API ERROR:")
        print(error)


# ---------------------------------------------------------
# LOG-003: SERVICE ACCOUNT TOKEN GENERATION DETECTION
# ---------------------------------------------------------

def inspect_service_account_token_activity(
    logging_client,
    findings,
    threshold=5,
    window_minutes=10
):

    print("\nSERVICE ACCOUNT TOKEN ACTIVITY DETECTION")
    print("=" * 65)

    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    cutoff_text = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")

    log_name = (
        f"projects/{PROJECT_ID}/logs/"
        "cloudaudit.googleapis.com%2Fdata_access"
    )

    filter_expression = (
        f'logName="{log_name}" '
        'AND protoPayload.serviceName="iamcredentials.googleapis.com" '
        'AND protoPayload.methodName="GenerateAccessToken" '
        f'AND timestamp >= "{cutoff_text}"'
    )

    try:

        entries = list(
            logging_client.list_entries(
                filter_=filter_expression,
                order_by="timestamp desc",
                max_results=1000,
                page_size=1000
            )
        )

        print(
            f"Token generation events retrieved: {len(entries)}"
        )

        grouped_events = defaultdict(list)

        for entry in entries:

            payload = entry.payload

            if not isinstance(payload, dict):
                continue

            authentication_info = payload.get(
                "authenticationInfo", {}
            )

            actor = authentication_info.get(
                "principalEmail", "Unknown"
            )

            # Google documents this resource label
            # as the target service account.
            resource_labels = (
                entry.resource.labels
                if entry.resource
                else {}
            )

            target_account = resource_labels.get("email_id")

            # Fallback to the GenerateAccessToken request.
            if not target_account:

                request = payload.get("request", {})
                target_account = request.get("name", "Unknown")

            timestamp = entry.timestamp

            if isinstance(timestamp, str):

                timestamp = datetime.fromisoformat(
                    timestamp.replace("Z", "+00:00")
                )

            if timestamp and timestamp.tzinfo is None:

                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            if timestamp is None:
                continue

            key = (actor, target_account)

            grouped_events[key].append(timestamp)

        total_bursts = 0

        for (actor, target_account), timestamps in grouped_events.items():

            timestamps.sort()

            recent_events = deque()

            highest_count = 0
            highest_start = None
            highest_end = None

            for timestamp in timestamps:

                recent_events.append(timestamp)

                while (
                    recent_events
                    and timestamp - recent_events[0]
                    > timedelta(minutes=window_minutes)
                ):

                    recent_events.popleft()

                if len(recent_events) > highest_count:

                    highest_count = len(recent_events)
                    highest_start = recent_events[0]
                    highest_end = timestamp

            print("-" * 65)
            print(f"Actor: {actor}")
            print(f"Target service account: {target_account}")
            print(
                f"Total events in last 24 hours: {len(timestamps)}"
            )
            print(
                f"Highest event count in {window_minutes} minutes: "
                f"{highest_count}"
            )

            if highest_count >= threshold:

                total_bursts += 1

                add_finding(
                    findings,
                    "LOG-003",
                    "Repeated service account token generation",
                    "MEDIUM",
                    target_account,
                    (
                        f"Actor: {actor}; "
                        f"Target: {target_account}; "
                        f"Events: {highest_count}; "
                        f"Window: {window_minutes} minutes; "
                        f"Start: {highest_start}; "
                        f"End: {highest_end}"
                    ),
                    (
                        "Review the token-generation frequency, "
                        "initiating identity, target service account "
                        "and business justification. Investigate "
                        "unusual activity before taking action."
                    )
                )

                print("Detection: LOG-003 generated.")

            else:

                print(
                    "Assessment: No token-generation burst detected."
                )

        print(
            "\nSuspicious activity groups flagged:",
            total_bursts
        )

        if not grouped_events:

            print(
                "No token-generation events found in the search period."
            )

    except Forbidden as error:

        print("\nPERMISSION DENIED:")
        print(error)

    except GoogleAPICallError as error:

        print("\nGOOGLE CLOUD API ERROR:")
        print(error)


# ---------------------------------------------------------
# TASK 5.9: SEVERITY SORTING AND SUMMARY
# ---------------------------------------------------------

def print_findings(findings):

    print("\nSECURITY ASSESSMENT RESULTS")
    print("=" * 65)

    if not findings:

        print("No security findings detected.")

        print("\nSEVERITY SUMMARY")
        print("=" * 65)

        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            print(f"{severity}: 0")

        print("Total findings: 0")
        return

    # Lower number means higher priority.
    severity_priority = {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 3,
        "LOW": 4
    }

    # Validate all findings before sorting or displaying them.
    for finding in findings:

        severity = str(
            finding.get("severity", "")
        ).upper()

        if severity not in VALID_SEVERITIES:

            raise ValueError(
                f"Finding {finding.get('rule_id', 'UNKNOWN')} has "
                f"invalid severity '{finding.get('severity')}'."
            )

        finding["severity"] = severity

    sorted_findings = sorted(
        findings,
        key=lambda finding: severity_priority[finding["severity"]]
    )

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for finding in sorted_findings:

        severity_counts[finding["severity"]] += 1

        print("-" * 65)
        print(f"Rule ID: {finding['rule_id']}")
        print(f"Finding: {finding['title']}")
        print(f"Severity: {finding['severity']}")
        print(f"Resource: {finding['resource']}")
        print(f"Evidence: {finding['evidence']}")
        print(f"Recommendation: {finding['recommendation']}")

    print("\nSEVERITY SUMMARY")
    print("=" * 65)

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):

        print(
            f"{severity}: {severity_counts[severity]}"
        )

    print("\n" + "=" * 65)
    print(f"Total findings: {len(sorted_findings)}")


# ---------------------------------------------------------
# MAIN EXECUTION
# ---------------------------------------------------------

def main():

    print("CloudSentinel AI - Python Security Rule Engine")
    print("=" * 65)

    try:

        credentials, project = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )

        print("Google Cloud authentication successful.")
        print(f"Detected project: {project}")

        client = compute_v1.FirewallsClient(
            credentials=credentials
        )

        logging_client = logging_v2.Client(
            project=PROJECT_ID,
            credentials=credentials
        )

        instances_client = compute_v1.InstancesClient(
            credentials=credentials
        )

        print("\nRetrieving firewall configurations...")

        firewall_rules = list(
            client.list(project=PROJECT_ID)
        )

        print(
            f"Total firewall rules retrieved: {len(firewall_rules)}"
        )

        findings = []

        # Assess firewall rules.
        for rule in firewall_rules:

            assess_firewall_rule(rule, findings)

        # Perform VM exposure assessment.
        inspect_vm_instances(instances_client, findings)

        # Audit log detection.
        inspect_iam_policy_changes(
            logging_client,
            findings
        )

        inspect_privileged_role_additions(
            logging_client,
            findings
        )

        inspect_service_account_token_activity(
            logging_client,
            findings
        )

        # ---------------------------------------------------------
        # TASK 5.12: PREVENT DUPLICATE SECURITY FINDINGS
        # ---------------------------------------------------------

        original_finding_count = len(findings)

        findings, duplicate_count = deduplicate_findings(
            findings
        )

        unique_finding_count = len(findings)

        print("\nFINDING DEDUPLICATION SUMMARY")
        print("=" * 65)

        print("Original findings:", original_finding_count)
        print("Unique findings:", unique_finding_count)
        print("Duplicate findings removed:", duplicate_count)

        # Display unique findings sorted by severity.
        print_findings(findings)

        # TASK 5.10: Generate structured security reports.
        generate_assessment_reports(findings)

        # TASK 5.11: Map unique findings to CIS benchmarks.
        generate_cis_compliance_report(findings)

        print("\nSecurity rule engine execution completed.")
        print("Assessment mode: READ ONLY")

    except Forbidden as error:

        print("\nPERMISSION ERROR:")
        print(error)

    except GoogleAPICallError as error:

        print("\nGOOGLE CLOUD API ERROR:")
        print(error)

    except Exception as error:

        print("\nUNEXPECTED ERROR:")
        print(error)


if __name__ == "__main__":
    main()
