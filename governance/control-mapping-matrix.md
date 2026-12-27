# Control Mapping Matrix
| Control | Implementation | NIST CSF 2.0 | ISO 27001:2022 | Bahrain CBB/PDPL |
|---|---|---|---|---|
| Encryption/key lifecycle | KMS CMK rotation, S3 SSE-KMS | PR.DS-01 | A.8.24 | CBB Cyber Risk |
| Residency/retention/WORM | me-south-1, Object Lock 2555d (mode GRC decision), Glacier transition | GV.OC-03 | A.5.31/A.8.10 | PDPL Art.12, CBB 7-year retention |
| Access guardrails | S3 public access block, TLS-only, least-privilege IAM, exact service principals | PR.AA-05 | A.5.15/A.8.3 | PDPL Art.20 |
| Shift-left SDLC | devsecops-gate.yml Gitleaks/Semgrep/Checkov/Trivy/terraform validate | GV.SC/PR.PS-01 | A.8.25/A.8.28 | CBB change/vuln mgmt |
| Observability/audit | GuardDuty, Security Hub NIST 800-53, KMS CloudWatch logs | DE.CM-01 | A.8.15/A.8.16 | CBB monitoring/audit |
| SOAR containment | EventBridge ASFF S3 filter, Lambda quarantine, SQS DLQ, X-Ray | RS.MI-01 | A.5.26 | CBB rapid containment |
