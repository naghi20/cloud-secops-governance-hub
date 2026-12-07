# Regulatory & Framework Control Mapping Matrix

| Control Domain | Technical Implementation | NIST CSF 2.0 | ISO/IEC 27001:2022 | Bahrain CBB / PDPL Alignment |
| :--- | :--- | :--- | :--- | :--- |
| **Data Encryption** | KMS Customer-Managed Key (`aws_kms_key.secops_cmk`) with annual rotation + S3 SSE-KMS | `PR.DS-01` (Data-at-Rest Protection) | `A.8.24` (Use of Cryptography) | CBB Cyber Risk Module: Cryptographic protection of sensitive/customer data |
| **Access & Perimeter Guardrails** | S3 Public Access Block + Least-Privilege IAM Execution Roles | `PR.AA-05` (Access Permissions) | `A.5.15` / `A.8.3` (Access Control) | Bahrain PDPL Art. 20: Technical measures against unauthorized disclosure |
| **Shift-Left Secure SDLC** | GitHub Actions blocking merges on `Gitleaks`, `Semgrep`, `Checkov`, and `Trivy` findings | `GV.SC` / `PR.PS-01` (Configuration Management) | `A.8.25` / `A.8.28` (Secure Development) | CBB Change & Vulnerability Management governance prior to production |
| **Security Observability** | AWS GuardDuty + Security Hub (NIST 800-53) + Grafana Executive KPI Dashboard | `DE.CM-01` (Continuous Monitoring) | `A.8.15` / `A.8.16` (Logging & Monitoring) | Continuous audit trail and MTTD/MTTR KPI reporting to senior management |
| **Automated Containment (SOAR)** | EventBridge + Lambda auto-quarantine of exposed S3 buckets with JSON audit trail | `RS.MI-01` (Incident Containment) | `A.5.26` (Response to Security Incidents) | Rapid containment within regulatory incident notification SLAs |
