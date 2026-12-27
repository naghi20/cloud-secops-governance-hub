# Cloud SecOps & Governance Hub
AWS Cloud Security, DevSecOps and Continuous Compliance via Terraform: shift-left gates, hardened baseline, SOAR auto-remediation, ISO 27001:2022 / NIST CSF 2.0 / Bahrain CBB & PDPL governance.

## Data Flow

```mermaid
flowchart TD
    DEV["Code and Terraform changes"] --> GHA["GitHub Actions DevSecOps gates<br/>Gitleaks · Semgrep · Terraform validate<br/>Checkov · Trivy · unit tests"]
    GHA -->|"Approved change"| TF["Terraform AWS baseline"]
    TF --> KMS["AWS KMS customer managed key"]
    TF --> S3["Hardened Amazon S3 telemetry and access-log buckets<br/>Object Lock · encryption · public access blocked"]
    TF --> GD["Amazon GuardDuty"]
    TF --> SH["AWS Security Hub<br/>NIST 800-53 findings in ASFF"]
    GD --> SH
    SH --> EB["Amazon EventBridge rule<br/>S3 findings · HIGH or CRITICAL"]
    EB --> LAMBDA["AWS Lambda SOAR responder"]
    LAMBDA -->|"Quarantine"| PAB["Apply S3 public access block<br/>to the affected bucket"]
    LAMBDA --> CW["Amazon CloudWatch Logs<br/>JSON audit trail"]
    LAMBDA --> SNS["Amazon SNS<br/>security operations notification"]
    LAMBDA -.->|"Failed invocation"| DLQ["Amazon SQS dead-letter queue<br/>controlled replay and investigation"]
    KMS -.->|"Encrypts"| S3
    KMS -.->|"Encrypts"| CW
```

1. **Shift-left delivery gate:** Code and Terraform changes enter GitHub Actions, where the DevSecOps gates run Gitleaks secret scanning, Semgrep SAST, Terraform validation, Checkov and Trivy policy and vulnerability scanning, and Python unit tests. A failed gate blocks promotion of the change.
2. **Governed AWS baseline:** Approved changes are provisioned with Terraform as a hardened AWS baseline, including an AWS KMS customer managed key, encrypted Amazon S3 telemetry and access-log buckets with Object Lock and public access blocked, Amazon GuardDuty, and AWS Security Hub with NIST 800-53 controls.
3. **Continuous detection:** GuardDuty and Security Hub continuously evaluate the AWS environment and normalize security findings in AWS Security Finding Format (ASFF), providing a consistent, auditable record for governance and compliance reporting.
4. **High-severity event routing:** An Amazon EventBridge rule matches ASFF findings for Amazon S3 with **HIGH** or **CRITICAL** severity and routes only those priority events to the response workflow, reducing noise while preserving escalation for material exposure.
5. **Automated SOAR quarantine:** The AWS Lambda SOAR responder validates the finding and quarantines the affected S3 bucket by applying an S3 public access block, containing public exposure without waiting for manual intervention.
6. **Audit and notification:** Every response action is written as structured JSON to encrypted Amazon CloudWatch Logs for audit and investigation, and Amazon SNS notifies security operations so responders can review impact, ownership, and follow-up remediation.
7. **Failure handling:** If Lambda invocation or remediation fails, the event is retained in an Amazon SQS dead-letter queue (DLQ) for controlled replay and investigation, ensuring high-severity findings are not silently lost.

## Repository Structure
- `.github/workflows/devsecops-gate.yml` - Gitleaks, Semgrep, Terraform validate, Checkov, Trivy.
- `terraform/main.tf` - KMS CMK, hardened S3 telemetry (Object Lock) + access-log buckets, GuardDuty, Security Hub NIST 800-53.
- `terraform/soar.tf` - EventBridge S3 finding rule, Python 3.12 Lambda, SQS DLQ, encrypted CloudWatch Logs, account-scoped IAM, X-Ray.
- `terraform/variables.tf` - me-south-1 region, naming, Object Lock mode validation.
- `src/soar_responder/handler.py` - S3 public-access quarantine, ClientError handling, JSON audit logging.
- `governance/control-mapping-matrix.md` - NIST/ISO/CBB/PDPL mapping.
- `CHANGELOG.md` - change history.
- `tests/` - handler and ASFF sample-event tests.
## Production notes
Object Lock only at bucket creation (existing bucket = migration); COMPLIANCE mode irreversible - GRC/legal decision. Verify gates locally before commit; no apply without change approval, state backend, and AWS account review.

## Verification (no AWS apply)
```bash
terraform -chdir=terraform fmt -recursive
terraform -chdir=terraform init -backend=false
terraform -chdir=terraform validate
checkov -d terraform/ --framework terraform --soft-fail=false
semgrep scan --config p/python --config p/security-audit --error src/
gitleaks detect --source . -v
trivy fs --scanners vuln,misconfig --severity HIGH,CRITICAL --exit-code 1 .
python3 tests/test_handler.py
```
