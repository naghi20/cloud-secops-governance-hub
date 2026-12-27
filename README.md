# Cloud SecOps & Governance Hub
AWS Cloud Security, DevSecOps and Continuous Compliance via Terraform: shift-left gates, hardened baseline, SOAR auto-remediation, ISO 27001:2022 / NIST CSF 2.0 / Bahrain CBB & PDPL governance.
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
