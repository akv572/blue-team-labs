"""S3 public access guardian.

Triggered by EventBridge on CloudTrail events that can expose a bucket
(PutBucketPolicy, PutBucketAcl, DeletePublicAccessBlock). If the bucket
turns out to be publicly accessible, the function quarantines it:

1. Enables S3 Block Public Access (all four settings).
2. Replaces the bucket policy with one that explicitly denies anonymous
   access.
3. Tags the bucket `quarantined=true` for follow up.
4. Sends an SNS alert.

Set DRY_RUN=true to alert without changing anything. Recommended for the
first week in a real account while you tune for exceptions.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

try:  # Lambda runtime provides boto3; tests inject fakes instead.
    import boto3
except ImportError:  # pragma: no cover
    boto3 = None

from .notify import send_alert

# Condition keys that genuinely restrict a public principal.
RESTRICTIVE_CONDITIONS = {
    "aws:principalorgid",
    "aws:sourcevpce",
    "aws:sourcevpc",
    "aws:principalarn",
    "aws:principaltag",
}

PUBLIC_ACL_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _principal_is_public(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            values = value if isinstance(value, list) else [value]
            if "*" in values:
                return True
    return False


def _condition_restricts(condition: dict | None) -> bool:
    if not condition:
        return False
    for block in condition.values():
        if isinstance(block, dict):
            for key in block:
                if key.lower() in RESTRICTIVE_CONDITIONS:
                    return True
    return False


def policy_is_public(policy_doc: dict) -> bool:
    """True if any Allow statement grants access to everyone, unrestricted."""
    for statement in policy_doc.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue
        if _principal_is_public(statement.get("Principal")) and not _condition_restricts(
            statement.get("Condition")
        ):
            return True
    return False


def acl_is_public(grants: list) -> bool:
    """True if any ACL grant gives the public groups read or write access."""
    for grant in grants:
        grantee = grant.get("Grantee", {})
        if grantee.get("URI") in PUBLIC_ACL_GROUPS and grant.get("Permission") in (
            "READ", "WRITE", "FULL_CONTROL",
        ):
            return True
    return False


def check_bucket(s3_client, bucket: str) -> dict:
    """Return {'public': bool, 'reasons': [...]} for one bucket."""
    reasons = []
    try:
        policy = s3_client.get_bucket_policy(Bucket=bucket)["Policy"]
        if policy_is_public(json.loads(policy)):
            reasons.append("bucket policy allows Principal '*' without restriction")
    except Exception as exc:  # NoSuchBucketPolicy and friends
        if "NoSuchBucketPolicy" not in str(exc):
            reasons.append(f"policy check error: {exc}")
    try:
        grants = s3_client.get_bucket_acl(Bucket=bucket).get("Grants", [])
        if acl_is_public(grants):
            reasons.append("bucket ACL grants public group access")
    except Exception as exc:
        reasons.append(f"ACL check error: {exc}")
    return {"public": bool([r for r in reasons if "error" not in r]),
            "reasons": reasons}


def quarantine_bucket(s3_client, bucket: str) -> None:
    s3_client.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    deny_anonymous = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "QuarantineDenyAnonymous",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:PrincipalIsAWSService": "false"},
                          "StringNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:root"]}},
        }],
    }
    s3_client.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny_anonymous))
    s3_client.put_bucket_tagging(
        Bucket=bucket,
        Tagging={"TagSet": [
            {"Key": "quarantined", "Value": "true"},
            {"Key": "quarantined-at",
             "Value": datetime.now(timezone.utc).isoformat()},
        ]},
    )


def bucket_from_event(event: dict) -> str | None:
    detail = event.get("detail", {})
    params = detail.get("requestParameters") or {}
    return params.get("bucketName") or detail.get("resources", [{}])[0].get("ARN", "").split(":")[-1] or None


def lambda_handler(event, context=None, s3_client=None, sns_client=None) -> dict:
    s3_client = s3_client or boto3.client("s3")
    sns_client = sns_client or boto3.client("sns")
    dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"
    topic = os.environ.get("ALERT_TOPIC_ARN")

    bucket = bucket_from_event(event)
    if not bucket:
        return {"status": "ignored", "reason": "no bucket in event"}

    verdict = check_bucket(s3_client, bucket)
    if not verdict["public"]:
        return {"status": "ok", "bucket": bucket}

    if not dry_run:
        quarantine_bucket(s3_client, bucket)
    action = "would be quarantined (dry run)" if dry_run else "has been quarantined"
    send_alert(
        sns_client, topic,
        f"[S3 Guardian] Public bucket {bucket} {action}",
        f"Bucket '{bucket}' {action}.\n"
        f"Findings: {'; '.join(verdict['reasons'])}\n"
        f"Trigger event: {event.get('detail', {}).get('eventName')}",
    )
    return {"status": "quarantined" if not dry_run else "dry_run",
            "bucket": bucket, "reasons": verdict["reasons"]}
