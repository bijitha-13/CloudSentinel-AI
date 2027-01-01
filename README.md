# CloudSentinel AI



## Overview



CloudSentinel AI is a Google Cloud-focused security assessment and Cloud Security Posture Management (CSPM) learning project. It combines cloud asset discovery, security configuration assessment, IAM analysis, Infrastructure-as-Code security checks, retrieval-augmented generation (RAG), and controlled remediation workflows.



The application provides a dashboard and REST API for accessing security information and AI-assisted explanations.



The project emphasizes defensive cloud security, least privilege, credential protection, evidence-based findings, and human-approved remediation.



## Objectives



- Discover Google Cloud resources and configurations.

- Assess cloud security configurations against security recommendations.

- Identify potentially excessive IAM permissions.

- Analyze infrastructure configurations using security tools.

- Provide security explanations using a local RAG knowledge base.

- Generate remediation proposals for human review.

- Demonstrate a containerized application architecture.



## Architecture



The application consists of three main Docker services:



1\. **Streamlit Dashboard** – user-facing application interface.

2\. **FastAPI Backend** – API, authentication, authorization, and application services.

3\. **RAG Worker** – security knowledge retrieval and AI-assisted processing.



Supporting components include ChromaDB for vector storage and Ollama for local language-model inference.



Google Cloud discovery and assessment are performed through the authenticated local Python environment. Generated reports are made available to the Docker application. Local Google Cloud ADC credentials are deliberately not mounted into the containers.



See [docs/architecture.md](docs/architecture.md) for the architecture diagram and component relationships.



## Main Features



### Google Cloud Asset Discovery

- Discover supported Google Cloud resources.

- Collect resource and configuration information.

- Store discovered asset information in structured reports.



### Security Assessment

- Evaluate cloud configuration against security rules.

- Generate security findings with severity classifications.

- Produce CIS-related assessment reports where supported by the implemented checks.



### IAM Analysis

- Inspect project IAM policies.

- Analyze role permissions.

- Identify potentially excessive access.

- Review service-account security findings.



### Infrastructure-as-Code Security

- Use Terraform for infrastructure configuration and planning.

- Use Checkov for infrastructure security scanning.

- Use Open Policy Agent (OPA) for policy evaluation.

- Avoid applying infrastructure changes without appropriate review and authorization.



### RAG and AI Explanations

- Retrieve relevant security knowledge from the local knowledge base.

- Use ChromaDB for vector retrieval.

- Use Ollama with the configured Qwen2.5 model for local AI-assisted explanations.

- Keep retrieved security evidence distinct from generated explanations.



### Controlled Remediation

- Generate remediation proposals.

- Require human approval.

- Support test-environment validation.

- Keep automatic execution disabled.

- Keep production execution disabled in the configured workflow.



### API and Dashboard

- FastAPI REST API.

- Interactive API documentation.

- Streamlit dashboard.

- Authentication and permission checks.



## Technology Stack



| Area | Technologies |

|---|---|

| Cloud platform | Google Cloud Platform |

| Programming language | Python |

| Backend | FastAPI |

| Dashboard | Streamlit |

| Containerization | Docker |

| Container orchestration | Docker Compose |

| API documentation | OpenAPI / Swagger UI |

| Authentication | JWT |

| Password hashing | Argon2 |

| Authentication database | SQLite |

| Knowledge retrieval | ChromaDB |

| Local language model runtime | Ollama |

| Language model | Qwen2.5 |

| Infrastructure as Code | Terraform |

| IaC security scanning | Checkov |

| Policy evaluation | Open Policy Agent |

| Security knowledge | CIS and NIST reference material |



## Project Structure



```text

CloudSentinel\_AI/

│

├── api/

│   ├── core/

│   ├── routes/

│   └── services/

│

├── dashboard/

│

├── knowledge\_base/

│   ├── raw/

│   ├── processed/

│   └── rag\_worker.py

│

├── remediation/

│

├── reports/

│

├── data/

│

├── docs/

│   └── architecture.md

│

├── Dockerfile.api

├── Dockerfile.rag

├── Dockerfile.dashboard

├── docker-compose.yml

├── .dockerignore

├── .gitignore

├── .env.example

├── requirements.txt

├── requirements-rag.txt

├── requirements-dashboard.txt

└── README.md

```



Local runtime files, generated reports, databases, and additional project files may exist beyond this simplified structure.



## Prerequisites



The following tools are required for the demonstrated local deployment:



- Windows with PowerShell.

- Python 3.13.

- Docker Desktop with the WSL2 backend.

- Docker Compose.

- Ollama.

- The configured local Qwen2.5 model.

- Google Cloud project access for authenticated cloud discovery.



## Configuration



Application settings are managed through environment variables.



1\. Review `.env.example`.

2\. Create a local `.env` file using the example as a template.

3\. Set a strong, unique JWT secret.

4\. Configure the required application settings.

5\. Never commit `.env` or credential files to source control.



A JWT secret should be generated securely and kept private.



The `.gitignore` and `.dockerignore` files exclude sensitive configuration and local credential material from their respective workflows.



## Local Docker Deployment



Open PowerShell in the project directory.



### 1. Verify Docker



```powershell

docker --version

docker compose version

docker info

```



Ensure Docker Desktop is running.



### 2. Prepare environment configuration



Review `.env.example` and create or update `.env` with valid local settings.



Do not copy secrets into project documentation or share them in logs.



### 3. Prepare the local AI dependency



Ensure Ollama is running and the configured model is available:



```powershell

ollama list

```



The configured model is:



```text

qwen2.5:1.5b

```



### 4. Build and start the application



```powershell

docker compose up --build -d

```



### 5. Check service status



```powershell

docker compose ps

```



### 6. Review service logs



```powershell

docker compose logs --tail=100

```



### 7. Stop the application



```powershell

docker compose down

```



Named Docker volumes are used for persistent application data. Do not remove volumes unless their contents are no longer required.



## Application Access



After successful startup, the local services are accessed through:



| Component | Address |

|---|---|

| Dashboard | http://localhost:8503 |

| FastAPI | http://localhost:8000 |

| API documentation | http://localhost:8000/docs |

| API health | http://localhost:8000/health |



The RAG Worker listens on internal Docker port 8001 and is not published as a host port.



## Security Controls



The project incorporates the following security measures:



- JWT-based application authentication.

- Argon2 password hashing.

- Permission-based API access checks.

- Environment-based secret configuration.

- Exclusion of local secrets and authentication data from source-control and Docker build contexts.

- Local Google Cloud credential isolation from Docker containers.

- Internal-only RAG Worker networking.

- Read-only report mounting into the API container.

- Human approval for remediation workflows.

- Production remediation execution disabled.

- Infrastructure changes are not automatically applied as part of the assessment workflow.



These controls support a defensive security design. They do not, by themselves, establish production security certification.



## Deployment Scope and Limitations



The demonstrated deployment is a local Docker environment, not a public production deployment.



Important limitations:



- Authenticated Google Cloud discovery is performed in the local Python environment.

- Local ADC credentials are not mounted into Docker containers.

- The Docker API consumes saved reports.

- Live GCP operations inside Docker require a separately configured and secured runtime identity.

- The local Ollama service is an external dependency of the RAG Worker.

- Production readiness requires further hardening, testing, monitoring, backup planning, and deployment-specific security review.



## Documentation



Additional technical documentation is maintained in the `docs/` directory.



- [Architecture Diagram](docs/architecture.md)



## Disclaimer



This project is intended for defensive cloud-security learning, development, and demonstration. Perform assessments only on cloud environments for which appropriate authorization has been granted.



Review all findings and remediation proposals before making changes to cloud infrastructure. No automatic production remediation is enabled by the configured workflow.
