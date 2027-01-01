
from pathlib import Path

content = """# CloudSentinel AI – System Architecture

```mermaid
flowchart TB
    USER["User / Security Administrator"]

    subgraph GCP["Google Cloud Platform"]
        ASSET["Cloud Asset Inventory"]
        IAM["Cloud IAM"]
        COMPUTE["Compute Engine / VPC"]
        KMS["Cloud KMS"]
        GCS["Cloud Storage"]
    end

    subgraph LOCAL["Local Python Environment"]
        DISC["Asset Discovery"]
        ANALYSIS["Security Analysis Engine"]
        CIS["CIS Compliance"]
        IAMAN["IAM Risk Analysis"]
        IAC["Terraform / Checkov / OPA"]
        REPORTS["JSON Security Reports"]
    end

    subgraph DOCKER["Docker Compose"]
        DASH["Streamlit Dashboard :8503"]
        API["FastAPI :8000"]
        RAG["RAG Worker :8001"]
        CHROMA[("Chroma Database")]
        OLLAMA["Ollama – Qwen 2.5"]
        AUTH[("Authentication Database")]
    end

    USER --> DASH
    DASH --> API
    API --> AUTH
    API --> REPORTS
    API --> RAG
    RAG --> CHROMA
    RAG --> OLLAMA

    GCS --> ASSET
    IAM --> ASSET
    COMPUTE --> ASSET
    KMS --> ASSET
    ASSET --> DISC
    DISC --> ANALYSIS
    ANALYSIS --> CIS
    ANALYSIS --> IAMAN
    ANALYSIS --> IAC
    CIS --> REPORTS
    IAMAN --> REPORTS
    IAC --> REPORTS

    REPORTS -. "Read-only report mount" .-> API
```

## Deployment note

Google Cloud discovery runs in the authenticated local Python environment. Docker consumes saved reports and does not have Google Cloud ADC credentials mounted.
"""

output = Path("docs/architecture.md")
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(content, encoding="utf-8")

print("Architecture document created:", output)
print("File size:", output.stat().st_size, "bytes")
