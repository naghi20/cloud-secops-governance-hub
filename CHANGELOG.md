# Changelog

## 2026-12-27
- Corrected AWS service principals to exact names (`lambda.amazonaws.com`, `events.amazonaws.com`, `logging.s3.amazonaws.com`, `s3.amazonaws.com`, `sns.amazonaws.com`, `logs.<region>.amazonaws.com`); removed URL-style principals.
- Added `hashicorp/archive` provider and `terraform/soar.tf` SOAR stack.
- Scoped SOAR S3 IAM with `aws:ResourceAccount` condition.
- Refined EventBridge ASFF filter: ACTIVE + NEW + HIGH/CRITICAL + AwsS3Bucket.
- Aligned README structure with `governance/control-mapping-matrix.md`.
- Hardened `.gitignore` (Terraform state/plan/build excluded; lock file committed).
- Pinned Semgrep in CI; added workflow concurrency and job timeouts.
- No AWS apply performed.
