import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REMEDIATION_DIR = PROJECT_ROOT / "remediation"

PROPOSALS_FILE = REMEDIATION_DIR / "configuration_change_proposals.json"
APPROVALS_FILE = REMEDIATION_DIR / "approval_decisions.json"
HISTORY_FILE = REMEDIATION_DIR / "remediation_history.json"
DRY_RUN_FILE = REMEDIATION_DIR / "execution_dry_run_report.json"
VERIFICATIONS_FILE = REMEDIATION_DIR / "api_verification_records.json"


class RemediationNotFoundError(Exception):
    pass


class RemediationConflictError(Exception):
    pass

class InvalidEvidenceReferenceError(Exception):
    pass

def validate_evidence_files(evidence_files):
    if not isinstance(evidence_files, list):
        raise InvalidEvidenceReferenceError(
            "Evidence references must be a list."
        )

    if len(evidence_files) > 20:
        raise InvalidEvidenceReferenceError(
            "A maximum of 20 evidence files is allowed."
        )

    validated_files = []

    seen_files = set()

    for filename in evidence_files:
        if not isinstance(filename, str) or not filename.strip():
            raise InvalidEvidenceReferenceError(
                "Evidence filenames cannot be blank."
            )

        filename = filename.strip()

        if filename in seen_files:
            raise InvalidEvidenceReferenceError(
                "Duplicate evidence filenames are not allowed."
            )

        seen_files.add(filename)

        if (
            filename in {".", ".."}
            or Path(filename).name != filename
            or "/" in filename
            or "\\" in filename
            or ":" in filename
        ):
            raise InvalidEvidenceReferenceError(
                "Only plain filenames inside the remediation directory are allowed."
            )

        evidence_path = REMEDIATION_DIR / filename

        try:
            resolved_path = evidence_path.resolve(strict=True)
            resolved_path.relative_to(REMEDIATION_DIR.resolve(strict=True))
        except (OSError, ValueError):
            raise InvalidEvidenceReferenceError(
                "Evidence file must exist inside the remediation directory."
            )

        if not resolved_path.is_file():
            raise InvalidEvidenceReferenceError(
                "Evidence reference must point to a file."
            )

        validated_files.append(filename)

    return validated_files

def load_json(path):
    if not path.exists():
        raise FileNotFoundError(f"Required evidence file not found: {path.name}")

    return json.loads(path.read_text(encoding="utf-8-sig"))


def save_json_atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            json.dump(data, temporary_file, indent=2, ensure_ascii=False)
            temporary_file.write("\n")
            temporary_path = Path(temporary_file.name)

        os.replace(temporary_path, path)
    finally:
        if temporary_path and temporary_path.exists():
            temporary_path.unlink()


def get_proposals():
    report = load_json(PROPOSALS_FILE)
    proposals = report.get("proposals")

    if not isinstance(proposals, list):
        raise ValueError("Proposal report has an invalid structure.")

    return {
        "report_name": report.get("report_name"),
        "total_proposals": len(proposals),
        "automatic_execution": report.get("automatic_execution"),
        "gcp_changes_made": report.get("gcp_changes_made"),
        "proposals": proposals,
    }


def get_proposal(proposal_id):
    proposals = get_proposals()["proposals"]

    proposal = next(
        (item for item in proposals if item.get("proposal_id") == proposal_id),
        None,
    )

    if proposal is None:
        raise RemediationNotFoundError("Proposal ID not found.")

    return proposal


def get_remediation_history():
    return load_json(HISTORY_FILE)


def get_dry_run_report():
    return load_json(DRY_RUN_FILE)


def record_approval(proposal_id, approver, reason, decision):
    proposal = get_proposal(proposal_id)

    if proposal.get("approval_status") != "PENDING_APPROVAL":
        raise RemediationConflictError("Proposal is not pending approval.")

    if proposal.get("requires_human_approval") is not True:
        raise RemediationConflictError("Proposal does not require human approval.")

    if APPROVALS_FILE.exists():
        approval_data = load_json(APPROVALS_FILE)

        if approval_data.get("test_mode") is not False:
            raise RemediationConflictError(
                "Test-mode approval records cannot be used by this API."
            )
    else:
        approval_data = {
            "report_name": "CloudSentinel Approval Decisions",
            "test_mode": False,
            "decisions": [],
        }

    decisions = approval_data.get("decisions", [])

    if not isinstance(decisions, list):
        raise ValueError("Approval decision file has an invalid structure.")

    if any(item.get("proposal_id") == proposal_id for item in decisions):
        raise RemediationConflictError(
            "A decision already exists for this proposal."
        )

    status = "APPROVED" if decision == "approve" else "REJECTED"

    record = {
        "proposal_id": proposal_id,
        "finding_number": proposal.get("finding_number"),
        "rule_id": proposal.get("rule_id"),
        "approver": approver,
        "decision": status,
        "reason": reason,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "execution_authorized": False,
    }

    approval_data["decisions"].append(record)
    approval_data["updated_at_utc"] = datetime.now(timezone.utc).isoformat()

    save_json_atomic(APPROVALS_FILE, approval_data)

    return {
        "message": "Approval decision recorded.",
        "record": record,
        "execution_authorized": False,
        "gcp_changes_made": False,
    }


def record_verification_evidence(
    proposal_id,
    submitted_by,
    verification_status,
    method,
    notes,
    evidence_files,
):
    get_proposal(proposal_id)

    evidence_files = validate_evidence_files(evidence_files)

    if VERIFICATIONS_FILE.exists():
        data = load_json(VERIFICATIONS_FILE)
    else:
        data = {
            "report_name": "CloudSentinel API Verification Submissions",
            "records": [],
        }

    records = data.get("records")

    if not isinstance(records, list):
        raise ValueError("Verification record file has an invalid structure.")

    record = {
        "proposal_id": proposal_id,
        "submitted_by": submitted_by,
        "submitted_verification_status": verification_status,
        "method": method,
        "notes": notes,
        "evidence_files": evidence_files,
        "record_status": "SUBMITTED_FOR_REVIEW",
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "gcp_changes_made": False,
    }

    records.append(record)
    data["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
    save_json_atomic(VERIFICATIONS_FILE, data)

    return {
        "message": "Verification evidence submission recorded for review.",
        "record": record,
        "gcp_changes_made": False,
    }


def get_verification_records():
    if not VERIFICATIONS_FILE.exists():
        return {
            "report_name": "CloudSentinel API Verification Submissions",
            "total_records": 0,
            "records": [],
        }

    data = load_json(VERIFICATIONS_FILE)
    records = data.get("records", [])

    return {
        "report_name": data.get("report_name"),
        "total_records": len(records),
        "records": records,
    }
