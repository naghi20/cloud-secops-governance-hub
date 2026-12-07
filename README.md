# Cloud SecOps & Governance Hub

An end-to-end AWS Cloud Security, DevSecOps, and Continuous Compliance architecture provisioned via Terraform—bridging automated shift-left security gates, real-time threat observability, SOAR auto-remediation, and regulatory governance (**ISO/IEC 27001:2022**, **NIST CSF 2.0**, and **Bahrain CBB / PDPL**).

## Architecture Overview

```mermaid
flowchart LR
    subgraph DevSecOps["1. Shift-Left SDLC Gate (GitHub Actions)"]
        Code[Git Push / PR] --> Gitleaks[Gitleaks Secrets]
        Code --> Semgrep[Semgrep SAST]
        Code --> Checkov[Checkov IaC Policy]
        Code --> Trivy[Trivy CVE Scan]
    end

    subgraph Cloud["2. Hardened AWS Baseline & Observability"]
        Checkov -->|Pass| TF[Terraform IaC]
        TF --> KMS[KMS CMK Auto-Rotation]
        TF --> S3[(Encrypted Audit S3)]
        TF --> GD[Amazon GuardDuty]
        TF --> SH[AWS Security Hub: NIST 800-53]
    end

    subgraph SOAR["3. Automated Containment & Governance"]
        SH -->|High/Critical Finding| EB[EventBridge Rule]
        EB --> Lambda[SOAR Containment Lambda]
        Lambda -->|Auto-Quarantine| S3
        Lambda --> CW[CloudWatch Audit Trail]
        SH & CW --> Gov[GRC Control Mapping & Risk Register]
    end
```

## Repository Structure
* **`.github/workflows/`** — Shift-left DevSecOps CI pipeline enforcing secrets, SAST, IaC, and CVE gates.
* **`terraform/`** — Hardened AWS security baseline (KMS CMK, encrypted S3 telemetry bucket, GuardDuty, Security Hub).
* **`src/soar_responder/`** — Python 3.12 Lambda function for automated S3 public-access quarantine and JSON audit logging.
* **`governance/`** — Executive GRC artifacts mapping technical controls to **ISO 27001:2022**, **NIST CSF 2.0**, and **Bahrain CBB / PDPL**.
