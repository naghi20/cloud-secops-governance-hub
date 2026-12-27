terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}
provider "aws" { region = var.aws_region }
data "aws_caller_identity" "current" {}

resource "aws_kms_key" "secops_cmk" {
  description             = "CMK for S3 audit telemetry, SNS alerts, CloudWatch SOAR logs, SQS DLQ"
  deletion_window_in_days = 14
  enable_key_rotation     = true
  tags                    = { Project = var.project_name, Compliance = "ISO27001-CBB" }
}
resource "aws_kms_key_policy" "secops_cmk_policy" {
  key_id = aws_kms_key.secops_cmk.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableRootAccountIAMGovernance"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchLogsSOARLogGroupOnly"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.project_name}-soar-responder*"
          }
        }
      },
      {
        Sid       = "AllowSNSAlertsTopicOnly"
        Effect    = "Allow"
        Principal = { Service = "sns.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
          ArnLike      = { "aws:SourceArn" = aws_sns_topic.security_alerts.arn }
        }
      }
    ]
  })
}

# S3 server access log destination: AES256 only (SSE-KMS not supported for log delivery)
resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_18:Access log sink itself (Owner: SecOps-Lead, Review: 2027-06-30)
  #checkov:skip=CKV_AWS_144:Single-region Bahrain PDPL residency (Owner: GRC-Lead, Review: 2027-06-30)
  #checkov:skip=CKV2_AWS_62:No event notifications on log sink (Owner: SecOps-Lead, Review: 2027-06-30)
  #checkov:skip=CKV_AWS_145:S3 server access log destination supports AES256 only (Owner: SecOps-Lead, Review: 2027-06-30)
  bucket = "${var.project_name}-access-logs-${data.aws_caller_identity.current.account_id}"
}
resource "aws_s3_bucket_public_access_block" "access_logs_block" {
  bucket                  = aws_s3_bucket.access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
#trivy:ignore:AWS-0132 S3 server access log destination supports AES256 only, not SSE-KMS (Owner: SecOps-Lead, Review: 2027-06-30)
resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs_sse" {
  bucket = aws_s3_bucket.access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
resource "aws_s3_bucket_versioning" "access_logs_versioning" {
  bucket = aws_s3_bucket.access_logs.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_policy" "access_logs_policy" {
  bucket = aws_s3_bucket.access_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowS3ServerAccessLogDelivery"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.access_logs.arn}/*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
          ArnLike      = { "aws:SourceArn" = aws_s3_bucket.security_telemetry.arn }
        }
      },
      {
        Sid       = "EnforceTLSOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.access_logs.arn, "${aws_s3_bucket.access_logs.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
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

# Telemetry bucket with Object Lock (WORM). NOTE: Object Lock only at creation;
# existing bucket requires migration to a new bucket. COMPLIANCE mode cannot be
# shortened/bypassed even by root - GRC/legal decision before apply.
resource "aws_s3_bucket" "security_telemetry" {
  #checkov:skip=CKV_AWS_144:Single-region Bahrain PDPL residency (Owner: GRC-Lead, Review: 2027-06-30)
  bucket              = "${var.project_name}-telemetry-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
}
resource "aws_s3_bucket_object_lock_configuration" "telemetry_lock" {
  bucket = aws_s3_bucket.security_telemetry.id
  rule {
    default_retention {
      mode = var.object_lock_mode
      days = 2555
    }
  }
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
    bucket_key_enabled = true
  }
}
resource "aws_s3_bucket_versioning" "telemetry_versioning" {
  bucket = aws_s3_bucket.security_telemetry.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_logging" "telemetry_logging" {
  bucket        = aws_s3_bucket.security_telemetry.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "telemetry-access-logs/"
}
resource "aws_s3_bucket_policy" "telemetry_policy" {
  bucket = aws_s3_bucket.security_telemetry.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "EnforceTLSOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.security_telemetry.arn, "${aws_s3_bucket.security_telemetry.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}
# No expiration rule: Object Lock retention (2555d) governs deletion; lifecycle
# expiration would conflict with locked versions. Transition to Glacier only.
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
    Statement = [{
      Sid       = "AllowS3TelemetryPublish"
      Effect    = "Allow"
      Principal = { Service = "s3.amazonaws.com" }
      Action    = "SNS:Publish"
      Resource  = aws_sns_topic.security_alerts.arn
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike      = { "aws:SourceArn" = aws_s3_bucket.security_telemetry.arn }
      }
    }]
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
resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Standalone member account; org delegation at root (Owner: SecOps-Lead, Review: 2027-06-30)
  enable = true
}
resource "aws_securityhub_account" "main" {}
resource "aws_securityhub_standards_subscription" "nist_800_53" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/nist-800-53/v/5.0.0"
}
