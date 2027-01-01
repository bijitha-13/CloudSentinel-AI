
import json
from pathlib import Path
from datetime import datetime, timezone

from project_config import PROJECT_ID, ORGANIZATION_ID, ADMIN_EMAIL
ORG_ID = ORGANIZATION_ID
USER_EMAIL = ADMIN_EMAIL

if not ORGANIZATION_ID or not ADMIN_EMAIL:
    raise RuntimeError(
        "Set CLOUDSENTINEL_ORGANIZATION_ID and "
        "CLOUDSENTINEL_ADMIN_EMAIL in .env before running this script."
    )


OUTPUT_FILE = Path("reports/admin_privilege_assessment.json")

role_assessments = [
    {
        "role": "roles/owner",
        "display_name": "Owner (Legacy)",
        "assignment_scope": "PROJECT",
        "assignment_source": "Direct project assignment",
        "evidence": [
            "Confirmed through project IAM Console",
            "Confirmed through Python projects.getIamPolicy API"
        ],
        "risk_level": "CRITICAL",
        "security_assessment": (
            "Broad project-level administrative access. "
            "Includes extensive permissions to manage resources, "
            "IAM policies, service accounts and services."
        ),
        "recommendation": (
            "Review whether full project ownership is required "
            "for the user's responsibilities. Consider narrower "
            "predefined roles if full ownership is unnecessary."
        )
    },
    {
        "role": "roles/resourcemanager.organizationAdmin",
        "display_name": "Organization Administrator",
        "assignment_scope": "ORGANIZATION",
        "assignment_source": "Inherited from the configured organization",
        "evidence": [
            "Confirmed through project IAM Console inheritance information",
            "Role definition inspected through IAM API",
            "Organization IAM API inspection returned HTTP 403"
        ],
        "risk_level": "CRITICAL",
        "security_assessment": (
            "Can manage IAM policies across organization, folder "
            "and project resources. This is broad organization-level "
            "administrative access."
        ),
        "recommendation": (
            "Verify whether organization-wide IAM administration "
            "is required. Consider narrower administrative access "
            "if the responsibility is limited to one project."
        )
    },
    {
        "role": "roles/resourcemanager.projectMover",
        "display_name": "Project Mover",
        "assignment_scope": "ORGANIZATION",
        "assignment_source": "Inherited from the configured organization",
        "evidence": [
            "Confirmed through project IAM Console inheritance information",
            "Role definition inspected through IAM API"
        ],
        "risk_level": "HIGH",
        "security_assessment": (
            "Allows project movement and project updates. Moving "
            "a project can change the inherited IAM and organization "
            "policy environment."
        ),
        "recommendation": (
            "Review whether project movement is part of the user's "
            "responsibilities. Restrict this capability if unnecessary."
        )
    },
    {
        "role": "roles/serviceusage.serviceUsageAdmin",
        "display_name": "Service Usage Admin",
        "assignment_scope": "ORGANIZATION",
        "assignment_source": "Inherited from the configured organization",
        "evidence": [
            "Confirmed through project IAM Console inheritance information",
            "Role definition inspected through IAM API"
        ],
        "risk_level": "HIGH",
        "security_assessment": (
            "Can enable and disable APIs and manage service quotas "
            "and service-related policies. Disabling required APIs "
            "can disrupt project workloads."
        ),
        "recommendation": (
            "Verify whether organization-wide service administration "
            "is necessary. Consider limiting the role's scope where possible."
        )
    }
]


def main():
    report = {
        "report_name": "CloudSentinel AI Administrative Privilege Assessment",
        "project_id": PROJECT_ID,
        "organization_id": ORG_ID,
        "principal_examined": USER_EMAIL,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "assessment_type": "Administrative role and assignment scope review",
        "read_only_assessment": True,
        "roles_examined": len(role_assessments),
        "scope_summary": {
            "direct_project_roles": 1,
            "inherited_organization_roles": 3,
            "unverified_role_scopes": 0
        },
        "roles": role_assessments,
        "limitations": [
            "Organization IAM API inspection was denied with HTTP 403.",
            "Organization-level assignment scope was confirmed through "
            "the Google Cloud Console inheritance information.",
            "Folder-level policies were not independently inspected.",
            "Role permission classification uses pattern-based analysis.",
            "Risk levels are assessment priorities, not proof that a role "
            "is unnecessary or actively misused."
        ],
        "overall_assessment": (
            "The examined principal has one direct project-level Owner "
            "assignment and three inherited organization-level "
            "administrative roles. This creates broad administrative "
            "access across the organization and the CloudSentinel AI "
            "project. Business necessity should be reviewed before "
            "any permission changes."
        ),
        "changes_performed": False
    }

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== ADMINISTRATIVE PRIVILEGE ASSESSMENT ==========")
    print(f"Principal: {USER_EMAIL}")
    print(f"Roles assessed: {len(role_assessments)}")
    print("Direct project roles: 1")
    print("Inherited organization roles: 3")

    for role in role_assessments:
        print(
            f"{role['display_name']} | "
            f"{role['assignment_scope']} | "
            f"{role['risk_level']}"
        )

    print(f"\nReport generated: {OUTPUT_FILE.resolve()}")
    print("No IAM changes performed.")


if __name__ == "__main__":
    main()
