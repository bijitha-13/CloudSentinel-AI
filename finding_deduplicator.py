
import hashlib
import json


# ---------------------------------------------------------
# CLOUDSENTINEL AI
# TASK 5.12: PREVENT DUPLICATE SECURITY FINDINGS
# ---------------------------------------------------------

IDENTITY_FIELDS = (
    "rule_id",
    "resource",
    "evidence"
)


def generate_finding_fingerprint(finding):

    if not isinstance(finding, dict):
        raise TypeError("Each finding must be a dictionary.")

    missing_fields = [
        field for field in IDENTITY_FIELDS
        if field not in finding
    ]

    if missing_fields:
        raise ValueError(
            "Finding is missing identity fields: "
            + ", ".join(missing_fields)
        )

    identity = {}

    for field in IDENTITY_FIELDS:

        value = finding[field]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Finding identity field '{field}' "
                "must be a non-empty string."
            )

        identity[field] = " ".join(value.split())

    identity_string = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        identity_string.encode("utf-8")
    ).hexdigest()


def deduplicate_findings(findings):

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    unique_findings = []
    seen_fingerprints = set()
    duplicate_count = 0

    for finding in findings:

        fingerprint = generate_finding_fingerprint(finding)

        if fingerprint in seen_fingerprints:
            duplicate_count += 1
            continue

        seen_fingerprints.add(fingerprint)
        unique_findings.append(finding)

    return unique_findings, duplicate_count
