import json
import logging
import re
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)
s3 = boto3.client("s3")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def _bucket_name(resource_id):
    name = (resource_id or "").split(":::")[-1].strip()
    return name if BUCKET_RE.match(name) else None


def lambda_handler(event, context):
    """Quarantine public S3 buckets from active NEW HIGH/CRITICAL Security Hub findings."""
    findings = event.get("detail", {}).get("findings", [])
    remediated, failures = [], []
    for finding in findings:
        severity = finding.get("Severity", {}).get("Label")
        if severity not in ("HIGH", "CRITICAL"):
            continue
        if finding.get("RecordState") != "ACTIVE":
            continue
        if finding.get("Workflow", {}).get("Status") != "NEW":
            continue
        for resource in finding.get("Resources", []):
            if resource.get("Type") != "AwsS3Bucket":
                continue
            bucket = _bucket_name(resource.get("Id"))
            if not bucket:
                failures.append({"finding_id": finding.get("Id"), "error": "invalid bucket id"})
                continue
            try:
                s3.put_public_access_block(
                    Bucket=bucket,
                    PublicAccessBlockConfiguration={
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                )
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                logger.error("AUDIT_CONTAINMENT_FAILURE bucket=%s code=%s", bucket, code)
                failures.append({"bucket": bucket, "error_code": code, "finding_id": finding.get("Id")})
                continue
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": "ENFORCED_S3_BLOCK_PUBLIC_ACCESS",
                "bucket": bucket,
                "severity": severity,
                "finding_id": finding.get("Id"),
            }
            logger.info("AUDIT_CONTAINMENT_EVENT: %s", json.dumps(record))
            remediated.append(record)
    if failures:
        # Raise so async invocation retries and finally lands in DLQ for review.
        raise RuntimeError(json.dumps({"remediated": remediated, "failures": failures}))
    return {"statusCode": 200, "remediated_count": len(remediated), "details": remediated}
