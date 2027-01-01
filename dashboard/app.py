import plotly.express as px
import streamlit as st
import pandas as pd
import json
from pathlib import Path
from collections import Counter
from requests.exceptions import RequestException

from api_client import (
    login,
    get_assets,
    get_assessments,
    get_iam_analysis,
    get_iam_policies,
    get_iam_permissions,
    get_iam_recommendations,
    get_default_service_account,
    explain_question,
    get_remediation_proposals,
    get_remediation_history,
    get_remediation_dry_run,
    get_verification_records,
)

st.set_page_config(
    page_title="CloudSentinel AI | Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("🛡️ CloudSentinel AI")
st.caption("GCP Cloud Security Posture Management Dashboard")

if "api_token" not in st.session_state:
    st.session_state.api_token = None

if "assets_data" not in st.session_state:
    st.session_state.assets_data = None


# ---------------- AUTHENTICATION ----------------

st.sidebar.title("Admin Authentication")

if not st.session_state.api_token:
    with st.sidebar.form("admin_login"):
        email = st.text_input("Admin email")
        password = st.text_input("Admin password", type="password")
        submitted = st.form_submit_button("Login", use_container_width=True)

        if submitted:
            try:
                token = login(email.strip(), password)
                st.session_state.api_token = token
                st.session_state.assets_data = None
                st.sidebar.success("Authentication successful.")
                st.rerun()
            except RequestException:
                st.sidebar.error(
                    "Login failed. Check your credentials and ensure FastAPI is running."
                )
            except (KeyError, ValueError):
                st.sidebar.error("Unexpected authentication response.")

else:
    st.sidebar.success("Authenticated")
    if st.sidebar.button("Logout", use_container_width=True):
        st.session_state.api_token = None
        st.session_state.assets_data = None
        st.rerun()


st.sidebar.divider()
st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Dashboard",
    [
        "Overview",
        "Cloud Assets",
        "Security Findings",
        "IAM Analysis",
        "Infrastructure Policies",
        "AI Explanations",
        "Remediation",
        "Verification History",
    ],
)

st.sidebar.divider()
st.sidebar.caption("Local Development | Phase 11")



# ---------------- OVERVIEW ----------------

if page == "Overview":
    st.header("Security Overview")
    st.caption(
        "Live security summary retrieved from authenticated FastAPI endpoints."
    )

    if not st.session_state.api_token:
        st.warning("Please log in with your Admin account.")
    else:
        if st.button("Refresh Overview", type="primary"):
            st.session_state.pop("overview_data", None)
            st.session_state.pop("overview_errors", None)

        if "overview_data" not in st.session_state:
            token = st.session_state.api_token

            fetchers = {
                "assets": get_assets,
                "assessments": get_assessments,
                "iam": get_iam_analysis,
                "remediation": get_remediation_proposals,
            }

            overview_data = {}
            overview_errors = {}

            for key, fetcher in fetchers.items():
                try:
                    overview_data[key] = fetcher(token)

                except RequestException as exc:
                    status_code = getattr(
                        getattr(exc, "response", None),
                        "status_code",
                        None,
                    )

                    if status_code == 401:
                        st.session_state.api_token = None
                        st.session_state.pop("overview_data", None)
                        st.session_state.pop("overview_errors", None)
                        st.error("Session expired. Please log in again.")
                        st.rerun()

                    overview_data[key] = None
                    overview_errors[key] = (
                        f"HTTP {status_code}"
                        if status_code
                        else "Connection error"
                    )

                except Exception:
                    overview_data[key] = None
                    overview_errors[key] = "Unexpected error"

            st.session_state.overview_data = overview_data
            st.session_state.overview_errors = overview_errors

        data = st.session_state.overview_data

        assets_data = data.get("assets")
        assessment_data = data.get("assessments")
        iam_data = data.get("iam")
        remediation_data = data.get("remediation")

        asset_count = (
            assets_data.get(
                "total_assets",
                len(assets_data.get("assets", [])),
            )
            if assets_data is not None else "Unavailable"
        )

        finding_count = (
            assessment_data.get("assessment_summary", {}).get(
                "total_findings",
                len(assessment_data.get("findings", [])),
            )
            if assessment_data is not None else "Unavailable"
        )

        iam_count = (
            iam_data.get(
                "finding_count",
                len(iam_data.get("findings", [])),
            )
            if iam_data is not None else "Unavailable"
        )

        remediation_count = (
            remediation_data.get(
                "total_proposals",
                len(remediation_data.get("proposals", [])),
            )
            if remediation_data is not None else "Unavailable"
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Cloud Assets", asset_count)
        col2.metric("Security Findings", finding_count)
        col3.metric("IAM Risks", iam_count)
        col4.metric("Remediation Proposals", remediation_count)

        errors = st.session_state.get("overview_errors", {})

        if errors:
            st.warning(
                "Some dashboard metrics could not be retrieved."
            )

            for key, error in errors.items():
                st.caption(f"{key.title()}: {error}")

        st.subheader("Dashboard Modules")
        st.write(
            "Explore cloud assets, security findings, IAM analysis, "
            "infrastructure policies, AI explanations and remediation tracking."
        )



# ---------------- CLOUD ASSETS ----------------

elif page == "Cloud Assets":
    st.header("Cloud Asset Overview")
    st.caption(
        "Live asset inventory retrieved from Google Cloud Asset Inventory through FastAPI."
    )

    if not st.session_state.api_token:
        st.warning("Please log in with your Admin account using the sidebar.")
    else:
        refresh = st.button("Refresh Cloud Assets", type="primary")

        if refresh or st.session_state.assets_data is None:
            try:
                st.session_state.assets_data = get_assets(
                    st.session_state.api_token
                )
            except RequestException as exc:
                status_code = getattr(
                    getattr(exc, "response", None),
                    "status_code",
                    None,
                )

                if status_code == 401:
                    st.session_state.api_token = None
                    st.session_state.assets_data = None
                    st.error("Your session has expired. Please log in again.")
                    st.rerun()
                else:
                    st.error(
                        "Unable to retrieve cloud assets. "
                        "Check that FastAPI is running."
                    )

        data = st.session_state.assets_data

        if data:
            assets = data.get("assets", [])
            project_id = data.get("project_id", "Unknown")

            st.caption(f"GCP Project: {project_id}")

            type_counts = Counter(
                asset.get("asset_type", "Unknown")
                for asset in assets
            )

            category_map = {
                "compute.googleapis.com/Firewall": "Firewalls",
                "compute.googleapis.com/Network": "Networks",
                "compute.googleapis.com/Subnetwork": "Subnetworks",
                "storage.googleapis.com/Bucket": "Storage Buckets",
            }

            counts = {
                category_map.get(asset_type, asset_type): count
                for asset_type, count in type_counts.items()
            }

            metric_columns = st.columns(4)
            metric_columns[0].metric("Total Assets", len(assets))
            metric_columns[1].metric(
                "Subnetworks", counts.get("Subnetworks", 0)
            )
            metric_columns[2].metric(
                "Firewalls", counts.get("Firewalls", 0)
            )
            metric_columns[3].metric(
                "Networks", counts.get("Networks", 0)
            )

            st.subheader("Asset Distribution")

            distribution = pd.DataFrame(
                [
                    {"Asset Category": category, "Count": count}
                    for category, count in sorted(counts.items())
                ]
            )

            if not distribution.empty:
                chart_col, summary_col = st.columns([2, 1])

                with chart_col:
                    st.bar_chart(
                        distribution.set_index("Asset Category")
                    )

                with summary_col:
                    st.dataframe(
                        distribution,
                        hide_index=True,
                        use_container_width=True,
                    )

            st.subheader("Discovered Cloud Resources")

            type_options = ["All"] + sorted(counts.keys())
            selected_type = st.selectbox(
                "Filter by asset category",
                type_options,
            )

            search_text = st.text_input(
                "Search by resource name",
                placeholder="Enter a resource name...",
            )

            filtered_assets = []

            for asset in assets:
                asset_type = category_map.get(
                    asset.get("asset_type", "Unknown"),
                    asset.get("asset_type", "Unknown"),
                )

                asset_name = asset.get("name", "")

                if selected_type != "All" and asset_type != selected_type:
                    continue

                if search_text and search_text.lower() not in asset_name.lower():
                    continue

                filtered_assets.append(asset)

            table_rows = []

            for asset in filtered_assets:
                resource = asset.get("resource") or {}

                table_rows.append({
                    "Resource Name": asset.get("name", ""),
                    "Asset Category": category_map.get(
                        asset.get("asset_type", "Unknown"),
                        asset.get("asset_type", "Unknown"),
                    ),
                    "Location": resource.get("location", "Unknown"),
                    "Last Updated": asset.get("update_time", "Unknown"),
                })

            st.caption(
                f"Showing {len(filtered_assets)} of {len(assets)} assets"
            )

            if table_rows:
                st.dataframe(
                    pd.DataFrame(table_rows),
                    hide_index=True,
                    use_container_width=True,
                )
            else:
                st.info("No assets match the selected filters.")

            st.subheader("Resource Details")

            if filtered_assets:
                asset_names = [
                    asset.get("name", "")
                    for asset in filtered_assets
                ]

                selected_name = st.selectbox(
                    "Select a resource",
                    asset_names,
                )

                selected_asset = next(
                    asset for asset in filtered_assets
                    if asset.get("name", "") == selected_name
                )

                resource = selected_asset.get("resource") or {}
                resource_data = resource.get("data") or {}

                st.write("**Resource name:**", selected_asset.get("name"))
                st.write("**Asset type:**", selected_asset.get("asset_type"))
                st.write(
                    "**Location:**",
                    resource.get("location", "Unknown"),
                )
                st.write(
                    "**Last updated:**",
                    selected_asset.get("update_time", "Unknown"),
                )

                with st.expander("View resource-specific configuration"):
                    st.json(resource_data)

                with st.expander("View complete asset record"):
                    st.json(selected_asset)


# ---------------- SECURITY FINDINGS ----------------

elif page == "Security Findings":
    st.header("Security Findings")
    st.caption(
        "Security assessment results retrieved from the authenticated FastAPI endpoint."
    )

    if not st.session_state.api_token:
        st.warning("Please log in with your Admin account.")
    else:
        if st.button("Refresh Security Findings", type="primary"):
            st.session_state.pop("assessment_data", None)

        if "assessment_data" not in st.session_state:
            try:
                st.session_state.assessment_data = get_assessments(
                    st.session_state.api_token
                )
            except RequestException as exc:
                status_code = getattr(
                    getattr(exc, "response", None),
                    "status_code",
                    None,
                )

                if status_code == 401:
                    st.session_state.api_token = None
                    st.error("Session expired. Please log in again.")
                    st.rerun()
                else:
                    st.error("Unable to retrieve security findings.")

        data = st.session_state.get("assessment_data")

        if data:
            summary = data.get("assessment_summary", {})
            findings = data.get("findings", [])

            st.subheader("Severity Overview")

            columns = st.columns(5)
            columns[0].metric(
                "Total Findings",
                summary.get("total_findings", len(findings)),
            )
            columns[1].metric("Critical", summary.get("critical", 0))
            columns[2].metric("High", summary.get("high", 0))
            columns[3].metric("Medium", summary.get("medium", 0))
            columns[4].metric("Low", summary.get("low", 0))

            # Corrected severity chart section

            severity_order = [
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW",
            ]

            severity_counts = Counter(
                str(finding.get("severity", "UNKNOWN")).upper()
                for finding in findings
            )

            chart_data = pd.DataFrame({
                "Severity": severity_order,
                "Findings": [
                    severity_counts.get(severity, 0)
                    for severity in severity_order
                ],
            })

            st.subheader("Findings by Severity")

            chart_col, summary_col = st.columns([2, 1])

            with chart_col:
                st.bar_chart(
                    chart_data.set_index("Severity")
                )

            with summary_col:
                st.dataframe(
                    chart_data,
                    hide_index=True,
                    use_container_width=True,
                )

            st.subheader("Security Finding Records")

            severity_options = ["All"] + severity_order
            selected_severity = st.selectbox(
                "Filter by severity",
                severity_options,
            )

            search_text = st.text_input(
                "Search findings",
                placeholder="Search rule ID, title or resource...",
            )

            filtered_findings = []

            for finding in findings:
                severity = str(
                    finding.get("severity", "UNKNOWN")
                ).upper()

                searchable_text = " ".join([
                    str(finding.get("rule_id", "")),
                    str(finding.get("title", "")),
                    str(finding.get("resource", "")),
                ]).lower()

                if selected_severity != "All" and severity != selected_severity:
                    continue

                if search_text and search_text.lower() not in searchable_text:
                    continue

                filtered_findings.append(finding)

            st.caption(
                f"Showing {len(filtered_findings)} of {len(findings)} findings"
            )

            if filtered_findings:
                table_data = []

                for finding in filtered_findings:
                    table_data.append({
                        "Rule ID": finding.get("rule_id", ""),
                        "Title": finding.get("title", ""),
                        "Severity": finding.get("severity", ""),
                        "Resource": finding.get("resource", ""),
                    })

                st.dataframe(
                    pd.DataFrame(table_data),
                    hide_index=True,
                    use_container_width=True,
                )

                finding_options = [
                    f"{finding.get('rule_id', 'UNKNOWN')} - "
                    f"{finding.get('title', 'Untitled')}"
                    for finding in filtered_findings
                ]

                selected_finding_label = st.selectbox(
                    "Select a finding to inspect",
                    finding_options,
                )

                selected_index = finding_options.index(
                    selected_finding_label
                )
                selected_finding = filtered_findings[selected_index]

                st.subheader("Finding Details")
                st.write(
                    "**Rule ID:**",
                    selected_finding.get("rule_id"),
                )
                st.write(
                    "**Title:**",
                    selected_finding.get("title"),
                )
                st.write(
                    "**Severity:**",
                    selected_finding.get("severity"),
                )
                st.write(
                    "**Resource:**",
                    selected_finding.get("resource"),
                )

                st.markdown("**Evidence**")
                st.write(
                    selected_finding.get(
                        "evidence",
                        "No evidence provided.",
                    )
                )

                st.markdown("**Recommendation**")
                st.write(
                    selected_finding.get(
                        "recommendation",
                        "No recommendation provided.",
                    )
                )

            else:
                st.info("No findings match the selected filters.")


# ---------------- IAM ANALYSIS ----------------

elif page == "IAM Analysis":
    st.header("IAM Risk Analysis")
    st.caption(
        "Identity and Access Management security assessment."
    )

    if not st.session_state.api_token:
        st.warning("Please log in with your Admin account.")
    else:
        if st.button("Refresh IAM Analysis", type="primary"):
            st.session_state.pop("iam_data", None)

        if "iam_data" not in st.session_state:
            try:
                token = st.session_state.api_token

                st.session_state.iam_data = {
                    "analysis": get_iam_analysis(token),
                    "policies": get_iam_policies(token),
                    "permissions": get_iam_permissions(token),
                    "recommendations": get_iam_recommendations(token),
                    "default_sa": get_default_service_account(token),
                }

            except RequestException as exc:
                status_code = getattr(
                    getattr(exc, "response", None),
                    "status_code",
                    None,
                )

                if status_code == 401:
                    st.session_state.api_token = None
                    st.error("Session expired. Please log in again.")
                    st.rerun()
                else:
                    st.error("Unable to retrieve IAM analysis.")
                    st.caption(
                        f"HTTP status: {status_code or 'Connection error'}"
                    )

        data = st.session_state.get("iam_data")

        if data:
            analysis = data["analysis"]
            permissions = data["permissions"]
            recommendations = data["recommendations"]
            policies = data["policies"]
            default_sa = data["default_sa"]

            findings = analysis.get("findings", [])
            severity_counts = analysis.get("severity_counts", {})

            st.subheader("IAM Risk Overview")

            columns = st.columns(4)
            columns[0].metric(
                "Overall Risk",
                analysis.get("overall_risk", "Unknown"),
            )
            columns[1].metric(
                "Total IAM Findings",
                analysis.get("finding_count", len(findings)),
            )
            columns[2].metric(
                "Unique Permissions",
                permissions.get(
                    "unique_permission_count_across_assigned_roles", 0
                ),
            )
            columns[3].metric(
                "Roles Reviewed",
                permissions.get("processed_role_count", 0),
            )

            st.subheader("IAM Findings by Severity")

            severity_order = [
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW",
                "INFORMATIONAL",
            ]

            severity_data = pd.DataFrame([
                {
                    "Severity": severity,
                    "Findings": severity_counts.get(severity, 0),
                }
                for severity in severity_order
            ])

            chart_col, count_col = st.columns([2, 1])

            with chart_col:
                st.bar_chart(
                    severity_data.set_index("Severity")
                )

            with count_col:
                st.dataframe(
                    severity_data,
                    hide_index=True,
                    use_container_width=True,
                )

            st.subheader("IAM Security Findings")

            if findings:
                finding_rows = []

                for finding in findings:
                    finding_rows.append({
                        "Finding ID": finding.get("finding_id", ""),
                        "Title": finding.get("title", ""),
                        "Severity": finding.get("severity", ""),
                        "Category": finding.get("category", ""),
                        "Status": finding.get("status", ""),
                    })

                st.dataframe(
                    pd.DataFrame(finding_rows),
                    hide_index=True,
                    use_container_width=True,
                )

                finding_options = [
                    f"{f.get('finding_id', 'UNKNOWN')} - "
                    f"{f.get('title', 'Untitled')}"
                    for f in findings
                ]

                selected_label = st.selectbox(
                    "Inspect an IAM finding",
                    finding_options,
                )

                selected_finding = findings[
                    finding_options.index(selected_label)
                ]

                st.markdown("**Evidence**")
                st.write(
                    selected_finding.get("evidence", "Not available.")
                )

                st.markdown("**Risk**")
                st.write(
                    selected_finding.get("risk", "Not available.")
                )

                st.markdown("**Recommendation**")
                st.write(
                    selected_finding.get(
                        "recommendation",
                        "Not available.",
                    )
                )
            else:
                st.info("No IAM findings returned.")

            st.subheader("IAM Role Permission Review")

            st.write(
                "Confirmed excessive permissions:",
                len(
                    permissions.get(
                        "confirmed_excessive_permissions", []
                    )
                ),
            )

            roles = permissions.get("roles", [])

            if roles:
                role_rows = []

                for role in roles:
                    role_rows.append({
                        "Role": role.get("role_name", ""),
                        "Title": role.get("title", ""),
                        "Permission Count": role.get(
                            "permission_count_from_api", 0
                        ),
                        "Classification": role.get(
                            "classification", ""
                        ),
                        "Reason": role.get("reason", ""),
                    })

                st.dataframe(
                    pd.DataFrame(role_rows),
                    hide_index=True,
                    use_container_width=True,
                )

            st.subheader("Custom IAM Role Recommendations")

            st.write(
                "Roles reviewed:",
                recommendations.get("roles_reviewed", 0),
            )

            st.write(
                "Custom roles created:",
                recommendations.get("custom_roles_created", False),
            )

            recs = recommendations.get("recommendations", [])

            if recs:
                for index, rec in enumerate(recs, start=1):
                    with st.expander(
                        f"{index}. {rec.get('current_role', 'Role recommendation')}"
                    ):
                        st.write(
                            "**Recommended role:**",
                            rec.get("custom_role_recommended", "Not specified"),
                        )
                        st.write(
                            "**Priority:**",
                            rec.get("priority", "Not specified"),
                        )
                        st.write(
                            "**Purpose:**",
                            rec.get("purpose", "Not specified"),
                        )
                        st.write(
                            "**Reason:**",
                            rec.get("reason", "Not specified"),
                        )
                        st.write(
                            "**Permissions to include:**",
                            rec.get("permissions_to_include", []),
                        )

            st.subheader("Project IAM Policy")

            project_policy = policies.get("project_iam_policy", {})

            st.write(
                "Policy status:",
                project_policy.get("status", "Unknown"),
            )
            st.write(
                "Total policy bindings:",
                project_policy.get("total_bindings", 0),
            )

            with st.expander("Inspect project IAM policy"):
                st.json(project_policy)

            sa_policy = policies.get("service_account_iam_policy", {})

            st.write(
                "Service account policy status:",
                sa_policy.get("status", "Unknown"),
            )

            with st.expander("Inspect service account policy result"):
                st.json(sa_policy)

            st.subheader("Default Compute Service Account")

            st.write(
                "Service account:",
                default_sa.get("service_account", "Not available"),
            )
            st.write(
                "Project policy status:",
                default_sa.get("project_policy_status", "Unknown"),
            )
            st.write(
                "Direct project binding status:",
                default_sa.get("direct_project_binding_status", "Unknown"),
            )
            st.write(
                "Resource-level IAM policy:",
                default_sa.get("resource_level_iam_policy", "Unknown"),
            )
            st.write(
                "Inherited organization/folder access:",
                default_sa.get(
                    "inherited_organization_or_folder_access", "Unknown"
                ),
            )

            st.subheader("Assessment Limitations")

            limitations = analysis.get("assessment_limitations", [])

            if limitations:
                for limitation in limitations:
                    st.warning(limitation)

            for limitation in permissions.get("important_limitations", []):
                st.info(limitation)

            st.caption(
                "These are saved IAM assessment results. "
                "Displaying recommendations does not change IAM roles or policies."
            )


# ---------------- INFRASTRUCTURE POLICIES ----------------

elif page == "Infrastructure Policies":
    st.header("Infrastructure Security Policies")
    st.caption(
        "Terraform security assessment using saved Checkov and OPA reports."
    )

    project_root = Path(__file__).resolve().parent.parent

    assessment_path = (
        project_root / "reports" / "iac_security_assessment_report.json"
    )
    checkov_path = (
        project_root / "reports" / "checkov_terraform_hardened_scan.json"
    )

    try:
        with open(assessment_path, encoding="utf-8") as file:
            assessment = json.load(file)

        with open(checkov_path, encoding="utf-8-sig") as file:
            checkov = json.load(file)

        checkov_summary = assessment.get("checkov", {})
        opa_summary = assessment.get("opa", {})
        opa_evaluations = opa_summary.get("evaluations", {})
        findings = assessment.get("findings", [])

        st.subheader("Assessment Scope")

        st.write("**Project:**", assessment.get("project", "Unknown"))
        st.write(
            "**Scope:**",
            assessment.get("assessment_scope", "Not specified"),
        )
        st.write(
            "**Generated:**",
            assessment.get("generated_at", "Unknown"),
        )
        st.write(
            "**Deployment performed:**",
            assessment.get("deployment_performed", "Unknown"),
        )

        st.warning(
            "This report assesses local Terraform test configurations. "
            "It is not a live GCP infrastructure scan. "
            "No Terraform deployment was performed."
        )

        st.divider()
        st.subheader("Checkov Terraform Scan")

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Resources Scanned",
            checkov_summary.get("resource_count", 0),
        )
        c2.metric("Passed", checkov_summary.get("passed", 0))
        c3.metric("Failed", checkov_summary.get("failed", 0))
        c4.metric("Skipped", checkov_summary.get("skipped", 0))

        st.write(
            "**Checkov version:**",
            checkov_summary.get("version", "Unknown"),
        )

        passed_checks = checkov.get("results", {}).get(
            "passed_checks", []
        )

        if passed_checks:
            st.markdown("**Passed security checks**")

            passed_rows = []

            for check in passed_checks:
                passed_rows.append({
                    "Check ID": check.get("check_id"),
                    "Check": check.get("check_name"),
                    "Resource": check.get("resource"),
                    "File": check.get("repo_file_path"),
                    "Line Range": str(check.get("file_line_range", [])),
                })

            st.dataframe(
                pd.DataFrame(passed_rows),
                hide_index=True,
                use_container_width=True,
            )

        failed_checks = checkov.get("results", {}).get(
            "failed_checks", []
        )

        if failed_checks:
            st.markdown("**Failed Checkov checks**")

            failed_rows = []

            for check in failed_checks:
                failed_rows.append({
                    "Check ID": check.get("check_id"),
                    "Check": check.get("check_name"),
                    "Resource": check.get("resource"),
                    "File": check.get("repo_file_path"),
                })

            st.dataframe(
                pd.DataFrame(failed_rows),
                hide_index=True,
                use_container_width=True,
            )
        else:
            st.success(
                "No failed checks in the saved hardened Checkov scan."
            )

        st.divider()
        st.subheader("Open Policy Agent (OPA) Evaluation")

        opa_col1, opa_col2, opa_col3 = st.columns(3)

        opa_col1.metric(
            "Evaluations",
            opa_summary.get("evaluation_count", 0),
        )
        opa_col2.metric(
            "Tests Passed",
            opa_summary.get("evaluation_tests_passed", 0),
        )
        opa_col3.metric(
            "Tests Failed",
            opa_summary.get("evaluation_tests_failed", 0),
        )

        opa_rows = []

        for name, result in opa_evaluations.items():
            opa_rows.append({
                "Evaluation": name,
                "Expected Allow": result.get("expected_allow"),
                "Actual Allow": result.get("actual_allow"),
                "Test Passed": result.get("test_passed"),
                "Violations": len(result.get("violations", [])),
            })

        if opa_rows:
            st.dataframe(
                pd.DataFrame(opa_rows),
                hide_index=True,
                use_container_width=True,
            )

        st.subheader("Policy Violations Detected in Test Inputs")

        if findings:
            for finding in findings:
                with st.expander(
                    f"{finding.get('severity', 'UNKNOWN')} | "
                    f"{finding.get('check_id', 'Unknown')} | "
                    f"{finding.get('title', 'Untitled')}"
                ):
                    st.write("**Source:**", finding.get("source"))
                    st.write("**Status:**", finding.get("status"))
                    st.write(
                        "**Resource:**",
                        finding.get("resource") or "Not specified",
                    )
                    st.write(
                        "**Recommendation:**",
                        finding.get("recommendation", "Not specified"),
                    )
        else:
            st.info(
                "No policy violations recorded in the assessment."
            )

        st.info(
            "The two HIGH findings above are deliberately generated "
            "insecure test cases. OPA correctly rejected those inputs, "
            "so the corresponding policy tests passed. They are not "
            "confirmed live GCP vulnerabilities."
        )

        st.divider()
        st.subheader("Assessment Limitations")

        for limitation in assessment.get("limitations", []):
            st.write(f"- {limitation}")

        st.caption(
            "Evidence source: saved local Checkov and OPA assessment reports. "
            "This page does not execute Terraform or modify GCP resources."
        )

    except FileNotFoundError as exc:
        st.error(
            f"Required assessment file not found: {exc.filename}"
        )

    except json.JSONDecodeError:
        st.error("An assessment JSON file could not be parsed.")

    except Exception:
        st.error(
            "Unable to display the infrastructure policy assessment."
        )


# ---------------- AI EXPLANATIONS ----------------

elif page == "AI Explanations":
    st.header("AI Security Explanations")
    st.caption(
        "Evidence-grounded security explanations using the local "
        "CloudSentinel RAG service."
    )

    if not st.session_state.api_token:
        st.warning(
            "Please log in with an account that has AI explanation permission."
        )

    else:
        with st.form("ai_explanation_form"):
            question = st.text_area(
                "Security question",
                placeholder=(
                    "Example: How can I prevent public access "
                    "to a GCP Cloud Storage bucket?"
                ),
                height=120,
                max_chars=4000,
            )

            top_k = st.slider(
                "Evidence chunks to retrieve",
                min_value=1,
                max_value=10,
                value=5,
            )

            retrieval_query = st.text_input(
                "Optional retrieval query",
                placeholder="Leave blank to search using your question.",
                max_chars=4000,
            )

            submitted = st.form_submit_button(
                "Generate Explanation",
                type="primary",
            )

        if submitted:
            if not question.strip():
                st.warning("Enter a security question first.")
            elif retrieval_query and not retrieval_query.strip():
                st.warning(
                    "Retrieval query cannot contain only spaces."
                )
            else:
                try:
                    with st.spinner(
                        "Retrieving security evidence and generating explanation..."
                    ):
                        result = explain_question(
                            token=st.session_state.api_token,
                            question=question.strip(),
                            top_k=top_k,
                            retrieval_query=(
                                retrieval_query.strip()
                                if retrieval_query.strip()
                                else None
                            ),
                        )

                    st.session_state.ai_explanation_result = result

                except RequestException as exc:
                    status_code = getattr(
                        getattr(exc, "response", None),
                        "status_code",
                        None,
                    )

                    if status_code == 401:
                        st.session_state.api_token = None
                        st.session_state.pop(
                            "ai_explanation_result", None
                        )
                        st.error(
                            "Session expired. Please log in again."
                        )
                        st.rerun()

                    elif status_code == 403:
                        st.error(
                            "Your account does not have permission "
                            "to generate AI explanations. "
                            "The ai.explain permission is required."
                        )

                    elif status_code == 502:
                        st.error(
                            "The AI explanation service is unavailable. "
                            "Check that the RAG worker and local Ollama service are running."
                        )

                    else:
                        st.error(
                            f"Unable to generate an explanation. "
                            f"HTTP status: {status_code or 'Connection error'}"
                        )

        result = st.session_state.get("ai_explanation_result")

        if result:
            st.divider()
            st.subheader("Explanation Result")

            status = result.get("generation_status", "UNKNOWN")
            model = result.get("model", "Unknown")

            st.write("**Generation status:**", status)
            st.write("**Model:**", model)

            if status == "GENERATED":
                st.success(
                    "Evidence-grounded explanation generated."
                )
            elif status == "BLOCKED_PROMPT_INJECTION":
                st.warning(
                    "The request was blocked by the prompt-injection detector."
                )
            elif status == "NO_EVIDENCE":
                st.warning(
                    "No relevant evidence was retrieved. "
                    "A grounded answer could not be generated."
                )

            st.markdown("### Question")
            st.write(result.get("question", ""))

            st.markdown("### AI Explanation")
            st.write(result.get("answer", "No answer returned."))

            # Display post-generation security validation
            validation = result.get("validation", {})

            st.markdown("### Security Answer Validation")

            if validation:
                if validation.get("is_valid"):
                    st.success("Validation passed. No predefined warning patterns detected.")
                else:
                    st.warning("Validation warnings detected.")

                    for issue in validation.get("validation_issues", []):
                        st.write(f"- {issue}")
            else:
                st.info("Validation result is not available.")

            sources = result.get("sources", [])
            st.markdown("### Retrieved Evidence")

            if sources:
                for index, source in enumerate(sources, start=1):
                    citation = (
                        source.get("citation") or "Citation unavailable"
                    )
                    source_file = (
                        source.get("source_file") or "Unknown source"
                    )
                    page_number = source.get("page_number")
                    distance = source.get("distance")
                    chunk_id = source.get("chunk_id")

                    with st.expander(
                        f"Evidence {index}: {citation}"
                    ):
                        st.write("**Citation:**", citation)
                        st.write("**Source file:**", source_file)
                        st.write(
                            "**Page number:**",
                            page_number
                            if page_number is not None
                            else "Not available",
                        )

                        if distance is not None:
                            st.write(
                                "**Retrieval distance:**",
                                distance,
                            )

                        if chunk_id:
                            st.write("**Chunk ID:**", chunk_id)
            else:
                st.info("No evidence sources were returned.")

            st.caption(
                "The retrieval distance is a technical similarity measure, "
                "not a confidence percentage. Verify important security "
                "decisions against the cited source material."
            )


# ---------------- REMEDIATION RECOMMENDATIONS ----------------

elif page == "Remediation":
    st.header("Remediation Recommendations")
    st.caption(
        "Review security remediation proposals, approval requirements, "
        "and execution status. This page does not execute changes."
    )

    token = st.session_state.api_token

    if not token:
        st.warning(
            "Please log in to access remediation proposals."
        )

    else:
        if st.button("Refresh Remediation Proposals"):
            st.session_state.pop("remediation_data", None)

        if "remediation_data" not in st.session_state:
            try:
                with st.spinner("Loading remediation proposals..."):
                    st.session_state.remediation_data = (
                        get_remediation_proposals(token)
                    )

            except RequestException as error:
                status_code = getattr(
                    getattr(error, "response", None),
                    "status_code",
                    None,
                )

                if status_code == 401:
                    st.session_state.api_token = None
                    st.error(
                        "Session expired. Please log in again."
                    )
                    st.rerun()

                elif status_code == 403:
                    st.error(
                        "Your account does not have remediation.read permission."
                    )

                else:
                    st.error(
                        "Unable to retrieve remediation proposals from the API."
                    )

            except Exception:
                st.error(
                    "An unexpected error occurred while loading proposals."
                )

        if "remediation_data" in st.session_state:
            report = st.session_state.remediation_data
            proposals = report.get("proposals", [])

            st.subheader("Proposal Overview")

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Total Proposals",
                report.get("total_proposals", len(proposals)),
            )

            col2.metric(
                "Automatic Execution",
                str(report.get("automatic_execution")),
            )

            col3.metric(
                "GCP Changes Made",
                str(report.get("gcp_changes_made")),
            )

            if not proposals:
                st.info(
                    "No remediation proposals were returned."
                )

            else:



                st.subheader("Severity Distribution")

                severity_order = [
                    "CRITICAL",
                    "HIGH",
                    "MEDIUM",
                    "LOW",
                    "INFORMATIONAL",
                ]

                severity_counts = Counter(
                    str(item.get("severity", "UNKNOWN")).strip().upper()
                    for item in proposals
                )

                severity_df = pd.DataFrame({
                    "Severity": severity_order,
                    "Count": [
                        severity_counts.get(severity, 0)
                        for severity in severity_order
                    ],
                })



                st.dataframe(
                    severity_df,
                    hide_index=True,
                    use_container_width=True,
                )

                severity_fig = px.bar(
                    severity_df,
                    x="Severity",
                    y="Count",
                    title="Proposals by Severity",
                    text="Count",
                    category_orders={
                        "Severity": severity_order
                    },
                )

                severity_fig.update_layout(
                    xaxis_title="Severity",
                    yaxis_title="Number of Proposals",
                    yaxis=dict(
                        rangemode="tozero",
                        dtick=1,
                    ),
                    showlegend=False,
                )

                st.plotly_chart(
                severity_fig,
                 use_container_width=True,
                  key="remediation_severity_chart",
                )



                st.subheader("Remediation Proposal List")

                proposal_rows = []

                for item in proposals:
                    proposal_rows.append({
                        "Proposal ID": item.get("proposal_id"),
                        "Finding": item.get("finding_number"),
                        "Rule ID": item.get("rule_id"),
                        "Title": item.get("title"),
                        "Severity": item.get("severity"),
                        "Resource": item.get("resource"),
                        "Approval Status": item.get("approval_status"),
                        "Execution Status": item.get("execution_status"),
                        "Requires Human Approval": item.get(
                            "requires_human_approval"
                        ),
                        "Executable": item.get("is_executable"),
                    })

                st.dataframe(
                    pd.DataFrame(proposal_rows),
                    use_container_width=True,
                    hide_index=True,
                )


                st.subheader("Proposal Details")

                proposal_ids = [
                    item.get("proposal_id")
                    for item in proposals
                    if item.get("proposal_id")
                ]

                if proposal_ids:
                    selected_id = st.selectbox(
                        "Select a proposal",
                        proposal_ids,
                    )

                    selected_proposal = next(
                        (
                            item for item in proposals
                            if item.get("proposal_id") == selected_id
                        ),
                        None,
                    )

                    if selected_proposal:
                        st.markdown(
                            f"**{selected_proposal.get('title', 'Untitled')}**"
                        )

                        col1, col2 = st.columns(2)

                        with col1:
                            st.write(
                                "**Proposal ID:**",
                                selected_proposal.get("proposal_id"),
                            )
                            st.write(
                                "**Severity:**",
                                selected_proposal.get("severity"),
                            )
                            st.write(
                                "**Resource:**",
                                selected_proposal.get("resource"),
                            )

                        with col2:
                            st.write(
                                "**Approval Status:**",
                                selected_proposal.get("approval_status"),
                            )
                            st.write(
                                "**Execution Status:**",
                                selected_proposal.get("execution_status"),
                            )
                            st.write(
                                "**Change Type:**",
                                selected_proposal.get("change_type"),
                            )

                        st.subheader("Original Security Evidence")
                        st.write(
                            selected_proposal.get("original_evidence")
                        )

                        st.subheader("Recommendation")

                        recommendation = selected_proposal.get(
                            "original_recommendation", {}
                        )

                        if isinstance(recommendation, dict):
                            st.write(
                                "**Objective:**",
                                recommendation.get("objective"),
                            )
                            st.write(
                                "**Priority:**",
                                recommendation.get("priority"),
                            )

                            st.write("**Recommended Actions:**")
                            for action in recommendation.get("actions", []):
                                st.markdown(f"- {action}")

                            st.write("**Verification Steps:**")
                            for step in recommendation.get(
                                "verification_steps", []
                            ):
                                st.markdown(f"- {step}")
                        else:
                            st.write(recommendation)

                        st.subheader("Evidence Limitations")
                        st.info(
                            selected_proposal.get(
                                "evidence_limitations",
                                "Not specified",
                            )
                        )

                        st.subheader("Proposed Configuration Change")
                        st.json(
                            selected_proposal.get("proposed_change", {})
                        )

                        st.subheader("Prerequisites")
                        for item in selected_proposal.get(
                            "prerequisites", []
                        ):
                            st.markdown(f"- {item}")

                        st.subheader("Verification Plan")
                        st.write(
                            selected_proposal.get("verification_plan")
                        )

                        st.subheader("Rollback Plan")
                        st.write(
                            selected_proposal.get("rollback_plan")
                        )

                        st.subheader("Execution Controls")

                        st.write(
                            "**Human approval required:**",
                            selected_proposal.get(
                                "requires_human_approval"
                            ),
                        )
                        st.write(
                            "**Manual values required:**",
                            selected_proposal.get(
                                "requires_manual_values"
                            ),
                        )
                        st.write(
                            "**Executable:**",
                            selected_proposal.get("is_executable"),
                        )

                        st.warning(
                            "This dashboard only displays remediation proposals. "
                            "It does not approve, reject, or execute changes."
                        )

                else:
                    st.info(
                        "No proposal IDs are available for inspection."
                    )


# ---------------- VERIFICATION HISTORY ----------------

elif page == "Verification History":
    st.header("Verification History")
    st.caption(
        "Review remediation activity, execution dry-run results, "
        "and verification evidence submitted through the API."
    )

    token = st.session_state.api_token

    if not token:
        st.warning(
            "Please log in to access verification history."
        )

    else:
        if st.button(
            "Refresh Verification History",
            type="primary",
        ):
            st.session_state.pop(
                "verification_history_data", None
            )

        if "verification_history_data" not in st.session_state:
            try:
                with st.spinner("Loading verification history..."):
                    st.session_state.verification_history_data = {
                        "history": get_remediation_history(token),
                        "dry_run": get_remediation_dry_run(token),
                        "verification": get_verification_records(token),
                    }

            except RequestException as error:
                status_code = getattr(
                    getattr(error, "response", None),
                    "status_code",
                    None,
                )

                if status_code == 401:
                    st.session_state.api_token = None
                    st.error(
                        "Session expired. Please log in again."
                    )
                    st.rerun()

                elif status_code == 403:
                    st.error(
                        "Your account does not have remediation.read permission."
                    )

                else:
                    st.error(
                        "Unable to retrieve verification history from the API."
                    )

        data = st.session_state.get(
            "verification_history_data"
        )

        if data:
            history = data.get("history", {})
            dry_run = data.get("dry_run", {})
            verification = data.get("verification", {})

            st.subheader("Remediation Activity")

            history_execution = history.get("execution", {})
            history_verification = history.get("verification", {})
            history_change = history.get("configuration_change", {})
            history_rollback = history.get("rollback", {})

            history_col1, history_col2 = st.columns(2)

            with history_col1:
                st.write(
                    "**Environment:**",
                    history.get("environment", "Not specified"),
                )
                st.write(
                    "**Proposal Reference:**",
                    history.get("proposal_reference", "Not specified"),
                )
                st.write(
                    "**Finding Reference:**",
                    history.get("finding_reference", "Not specified"),
                )

            with history_col2:
                st.write(
                    "**Execution Status:**",
                    history_execution.get("status", "Not specified"),
                )
                st.write(
                    "**Verification Status:**",
                    history_verification.get("status", "Not specified"),
                )
                st.write(
                    "**Rollback Status:**",
                    history_rollback.get("status", "Not specified"),
                )

            st.write("**Configuration Change:**")
            st.json(history_change)

            with st.expander(
                "View complete remediation history record"
            ):
                st.json(history)

            st.divider()

            st.subheader("Execution Dry-Run Results")

            dry_run_results = dry_run.get("results", [])

            blocked_count = sum(
                1 for item in dry_run_results
                if str(item.get("dry_run_status", "")).upper() == "BLOCKED"
            )

            executed_count = sum(
                1 for item in dry_run_results
                if item.get("executed") is True
            )


            dry_col1, dry_col2, dry_col3 = st.columns(3)

            dry_col1.metric(
                "Total Results",
                dry_run.get(
                    "total_proposals", len(dry_run_results)
                ),
            )
            dry_col2.metric("Blocked", blocked_count)
            dry_col3.metric("Executed", executed_count)

            st.write(
                "**Dry-run only:**",
                dry_run.get("dry_run_only", "Not specified"),
            )
            st.write(
                "**GCP changes made:**",
                dry_run.get("gcp_changes_made", "Not specified"),
            )
            st.write(
                "**Execution performed:**",
                dry_run.get("execution_performed", "Not specified"),
            )

            if dry_run_results:
                dry_run_rows = []

                for item in dry_run_results:
                    dry_run_rows.append({
                        "Proposal ID": item.get("proposal_id"),
                        "Status": item.get("status"),
                        "Reason": item.get("reason"),
                    })

                st.dataframe(
                    pd.DataFrame(dry_run_rows),
                    use_container_width=True,
                    hide_index=True,
                )

            with st.expander("View complete dry-run report"):
                st.json(dry_run)

            st.divider()

            st.subheader("Verification Evidence Submissions")

            records = verification.get("records", [])

            st.metric(
                "Total Verification Records",
                verification.get("total_records", len(records)),
            )

            if records:
                verification_rows = []

                for record in records:
                    verification_rows.append({
                        "Proposal ID": record.get("proposal_id"),
                        "Submitted By": record.get("submitted_by"),
                        "Verification Status": record.get(
                            "verification_status"
                        ),
                        "Record Status": record.get("record_status"),
                        "GCP Changes Made": record.get(
                            "gcp_changes_made"
                        ),
                    })

                st.dataframe(
                    pd.DataFrame(verification_rows),
                    use_container_width=True,
                    hide_index=True,
                )

                for index, record in enumerate(records, start=1):
                    with st.expander(
                        f"Verification Record {index}: "
                        f"{record.get('proposal_id', 'Unknown proposal')}"
                    ):
                        st.json(record)

            else:
                st.info(
                    "No verification evidence submissions were returned."
                )

            st.warning(
                "Verification submissions are evidence submitted for review. "
                "A submitted status does not independently establish that a "
                "GCP configuration has been verified. This page does not "
                "approve, reject, or execute remediation changes."
            )


# ---------------- OTHER MODULES ----------------

else:
    st.header(page)
    st.info(
        f"The {page} module will be implemented in its corresponding Phase 11 task."
    )
