terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

# 1. Cryptography: Customer-Managed KMS Key with Rotation & Explicit Policy
resource "aws_kms_key" "secops_cmk" {
  description             = "CMK for CloudTrail, S3 Audit Logs, and Security Telemetry"
  deletion_window_in_days = 14
  enable_key_rotation     = true

  tags = {
    Project    = var.project_name
    Compliance = "ISO27001-CBB"
  }
}

resource "aws_kms_key_policy" "secops_cmk_policy" {
  key_id = aws_kms_key.secops_cmk.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccountIAMGovernance"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })
}

# 2. Audit Access Logging Bucket (Satisfies CKV_AWS_18)
resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_18:Target access log bucket itself
  #checkov:skip=CKV_AWS_144:Single-region Bahrain PDPL data residency scope
  #checkov:skip=CKV2_AWS_62:Event notifications not required on access log sink
  bucket = "${var.project_name}-access-logs-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_public_access_block" "access_logs_block" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs_kms" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.secops_cmk.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "access_logs_versioning" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs_lifecycle" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    id     = "cbb-7-year-retention"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
    expiration {
      days = 2555
    }
  }
}

# 3. Primary Hardened S3 Bucket for Security & Audit Telemetry
resource "aws_s3_bucket" "security_telemetry" {
  #checkov:skip=CKV_AWS_144:Single-region Bahrain PDPL data residency constraint
  bucket = "${var.project_name}-telemetry-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_public_access_block" "telemetry_block" {
  bucket                  = aws_s3_bucket.security_telemetry.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry_kms" {
  bucket = aws_s3_bucket.security_telemetry.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.secops_cmk.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "telemetry_versioning" {
  bucket = aws_s3_bucket.security_telemetry.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "telemetry_logging" {
  bucket        = aws_s3_bucket.security_telemetry.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "telemetry-access-logs/"
}

resource "aws_s3_bucket_lifecycle_configuration" "telemetry_lifecycle" {
  bucket = aws_s3_bucket.security_telemetry.id
  rule {
    id     = "cbb-audit-retention"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
    expiration {
      days = 2555
    }
  }
}

resource "aws_sns_topic" "security_alerts" {
  name              = "${var.project_name}-security-alerts"
  kms_master_key_id = aws_kms_key.secops_cmk.id
}

resource "aws_sns_topic_policy" "security_alerts_policy" {
  arn = aws_sns_topic.security_alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "https://amazonaws.com" }
        Action    = "SNS:Publish"
        Resource  = aws_sns_topic.security_alerts.arn
        Condition = {
          ArnLike = { "aws:SourceArn" = aws_s3_bucket.security_telemetry.arn }
        }
      }
    ]
  })
}

resource "aws_s3_bucket_notification" "telemetry_notifications" {
  bucket = aws_s3_bucket.security_telemetry.id
  topic {
    topic_arn = aws_sns_topic.security_alerts.arn
    events    = ["s3:ObjectCreated:*"]
  }
  depends_on = [aws_sns_topic_policy.security_alerts_policy]
}

# 4. Threat Detection & Continuous Compliance Observability
resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Standalone member account baseline; org delegation managed at root
  enable = true
}

resource "aws_securityhub_account" "main" {}

resource "aws_securityhub_standards_subscription" "nist_csf" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/nist-800-53/v/5.0.0"
}
