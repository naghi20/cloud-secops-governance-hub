data "archive_file" "soar_zip" {
  type        = "zip"
  source_file = "${path.module}/../src/soar_responder/handler.py"
  output_path = "${path.module}/build/soar_responder.zip"
}
resource "aws_sqs_queue" "soar_dlq" {
  name                      = "${var.project_name}-soar-dlq"
  kms_master_key_id         = aws_kms_key.secops_cmk.arn
  message_retention_seconds = 1209600
}
resource "aws_cloudwatch_log_group" "soar_logs" {
  name              = "/aws/lambda/${var.project_name}-soar-responder"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.secops_cmk.arn
}
resource "aws_iam_role" "soar_exec" {
  name = "${var.project_name}-soar-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
resource "aws_iam_role_policy" "soar_least_priv" {
  name = "${var.project_name}-soar-policy"
  role = aws_iam_role.soar_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "EnforceS3BlockWithinAccount"
        Effect   = "Allow"
        Action   = ["s3:PutBucketPublicAccessBlock"]
        Resource = "arn:aws:s3:::*"
        Condition = {
          StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id }
        }
      },
      {
        Sid      = "WriteAuditLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.soar_logs.arn}:*"
      },
      {
        Sid      = "SendToDLQ"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.soar_dlq.arn
      },
      {
        Sid      = "UseCMKForDLQAndLogs"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource = aws_kms_key.secops_cmk.arn
      },
      {
        Sid      = "XRayTracing"
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = "*"
      }
    ]
  })
}
resource "aws_lambda_function" "soar_responder" {
  #checkov:skip=CKV_AWS_117:AWS API quarantine calls need AWS endpoints; VPC+NAT cost/complexity (Owner: SecOps-Lead, Review: 2027-06-30)
  #checkov:skip=CKV_AWS_272:Code signing at CI artifact gate (Owner: SecOps-Lead, Review: 2027-06-30)
  function_name                  = "${var.project_name}-soar-responder"
  role                           = aws_iam_role.soar_exec.arn
  runtime                        = "python3.12"
  handler                        = "handler.lambda_handler"
  filename                       = data.archive_file.soar_zip.output_path
  source_code_hash               = data.archive_file.soar_zip.output_base64sha256
  timeout                        = 30
  reserved_concurrent_executions = 5
  dead_letter_config { target_arn = aws_sqs_queue.soar_dlq.arn }
  tracing_config { mode = "Active" }
  depends_on = [aws_cloudwatch_log_group.soar_logs]
}
resource "aws_cloudwatch_event_rule" "sh_high_crit" {
  name        = "${var.project_name}-sh-high-critical-s3"
  description = "SOAR on active NEW HIGH/CRITICAL Security Hub S3 findings"
  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
        Severity    = { Label = ["HIGH", "CRITICAL"] }
        Resources   = { Type = ["AwsS3Bucket"] }
      }
    }
  })
}
resource "aws_cloudwatch_event_target" "soar_target" {
  rule      = aws_cloudwatch_event_rule.sh_high_crit.name
  target_id = "SOARContainmentLambda"
  arn       = aws_lambda_function.soar_responder.arn
  dead_letter_config { arn = aws_sqs_queue.soar_dlq.arn }
}
resource "aws_lambda_permission" "allow_eb" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.soar_responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sh_high_crit.arn
}
