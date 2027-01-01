# CloudSentinel AI - Backend Architecture

## 1. Objective
Build a modular Python backend using FastAPI to expose existing CloudSentinel AI capabilities through secure REST APIs.

## 2. Architecture Layers
- API layer: FastAPI routes and HTTP responses.
- Validation layer: Pydantic request and response schemas.
- Service layer: Application workflows and orchestration.
- Existing security modules: Discovery, assessment, IAM, RAG and remediation.
- Infrastructure layer: GCP APIs, local ChromaDB, local Ollama and JSON evidence.

## 3. Proposed Directory Structure
api/
  main.py
  routes/
    assets.py
    assessments.py
    iam.py
    explanations.py
    remediation.py
  services/
    asset_service.py
    assessment_service.py
    iam_service.py
    rag_service.py
    remediation_service.py
  schemas/
    asset.py
    assessment.py
    iam.py
    remediation.py
  core/
    config.py
    security.py
    exceptions.py
  dependencies.py
  ARCHITECTURE.md

## 4. Existing Component Integration
- Asset discovery: discover_storage_buckets_safe.py, discover_compute_network.py, discover_compute_instances.py, discover_firewall_rules.py, discover_iam_policies.py, discover_kms_inventory.py
- Security assessment: security_rule_engine.py, security_report_generator.py, assess_audit_logging.py, assess_kms_key_security.py
- IAM analysis: collect_iam_policies.py, analyze_iam_excessive_permissions.py, analyze_admin_role_privileges.py, generate_iam_security_findings.py
- RAG: knowledge_base/retrieval.py, knowledge_base/llm_integration.py
- Remediation: remediation/generate_config_proposals.py, remediation/approval_workflow.py, remediation/execution_dry_run.py, remediation/record_remediation_history.py

## 5. API Endpoints
GET  /api/v1/assets
POST /api/v1/assets/discover
GET  /api/v1/assessments
POST /api/v1/assessments/run
GET  /api/v1/iam/analysis
POST /api/v1/iam/analyze
POST /api/v1/ai/explain
GET  /api/v1/remediation/proposals
POST /api/v1/remediation/approve
POST /api/v1/remediation/verify
GET  /api/v1/remediation/history

## 6. Security Requirements
- Application authentication and role-based authorization.
- Separate application identity from GCP service identity.
- Validate all API input.
- Do not expose credentials or secrets in API responses.
- Keep CIS and NIST knowledge-base files local.
- Keep Ollama inference local.
- Require human approval for remediation.
- Do not execute cloud changes during application startup.
- Log security-relevant API activity without logging secrets.

## 7. Integration Safety
Existing scripts must be inspected before importing them.
Scripts with top-level execution must be refactored into callable functions.
Long-running discovery and RAG operations must not block the API event loop.
Service functions must preserve existing evidence and report formats.

## 8. Technology Stack
- Python
- FastAPI
- Uvicorn
- Pydantic
- Google Cloud Python libraries
- Existing ChromaDB RAG implementation
- Local Ollama
- Pytest

## 9. Deployment Scope
Initial implementation and testing will run locally.
No GCP deployment, new cloud resources or additional API enablement is included in this design task.
