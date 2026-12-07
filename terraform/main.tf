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

resource "aws_kms_key" "secops_cmk" {
  description             = "CMK for CloudTrail, S3 Audit Logs, and Security Telemetry"
  deletion_window_in_days = 14
  enable_key_rotation     = true

  tags = {
    Project    = var.project_name
    Compliance = "ISO27001-CBB"
  }
}

resource "aws_s3_bucket" "security_telemetry" {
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

resource "aws_guardduty_detector" "main" {
  enable = true
}

resource "aws_securityhub_account" "main" {}

resource "aws_securityhub_standards_subscription" "nist_csf" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/nist-800-53/v/5.0.0"
}
