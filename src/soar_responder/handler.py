import json
import logging
import boto3
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3 = boto3.client("s3")


def lambda_handler(event, context):
    """SOAR Containment Handler: Auto-quarantines public S3 buckets and logs audit evidence."""
    detail = event.get("detail", {})
    findings = detail.get("findings", [])
    remediated = []

    for finding in findings:
        severity = finding.get("Severity", {}).get("Label", "INFORMATIONAL")
        for resource in finding.get("Resources", []):
            if resource.get("Type") == "AwsS3Bucket" and severity in ("HIGH", "CRITICAL"):
                bucket_name = resource.get("Id", "").split(":::")[-1]
                s3.put_public_access_block(
                    Bucket=bucket_name,
                    PublicAccessBlockConfiguration={
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                )
                audit_record = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "action": "ENFORCED_S3_BLOCK_PUBLIC_ACCESS",
                    "bucket": bucket_name,
                    "severity": severity,
                    "finding_id": finding.get("Id"),
                }
                logger.info("AUDIT_CONTAINMENT_EVENT: %s", json.dumps(audit_record))
                remediated.append(audit_record)

    return {"statusCode": 200, "remediated_count": len(remediated), "details": remediated}
