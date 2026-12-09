"""IAM privilege escalation watch.

Triggered by EventBridge on CloudTrail IAM events that change who can do
what (AttachUserPolicy, AttachRolePolicy, PutUserPolicy, PutRolePolicy,
CreatePolicyVersion, AddUserToGroup). The policy being granted is scored
against a catalogue of escalation prone permissions; anything at or above
the threshold raises an SNS alert with the specific reasons.

This is a detection aid, not a preventive control: it tells you within
seconds that someone just granted dangerous permissions, so a human can
decide whether it was authorised.
"""

from __future__ import annotations

import json
import os
from urllib.parse import unquote_plus

try:
    import boto3
except ImportError:  # pragma: no cover
    boto3 = None

from .notify import send_alert

ALERT_THRESHOLD = 40

# Permissions that show up again and again in privilege escalation research.
DANGEROUS_ACTIONS = {
    "iam:createpolicyversion": (30, "can rewrite any policy it can reach"),
    "iam:setdefaultpolicyversion": (30, "can roll a policy back to a permissive version"),
    "iam:attachuserpolicy": (25, "can attach AdministratorAccess to a user"),
    "iam:attachrolepolicy": (25, "can attach AdministratorAccess to a role"),
    "iam:passrole": (25, "can hand a powerful role to a service it controls"),
    "iam:createaccesskey": (20, "can mint credentials for other users"),
    "iam:createloginprofile": (20, "can set console passwords for other users"),
    "iam:updateassumerolepolicy": (25, "can rewrite who may assume a role"),
    "organizations:*": (40, "can restructure the AWS Organization"),
    "lambda:createfunction": (10, "code execution primitive"),
    "ec2:runinstances": (10, "compute primitive, dangerous with PassRole"),
    "s3:*": (15, "full control of all buckets"),
}


def _actions_of(statement: dict) -> list[str]:
    actions = statement.get("Action", [])
    if isinstance(actions, str):
        actions = [actions]
    return [a.lower() for a in actions]


def score_policy(policy_doc: dict) -> tuple[int, list[str]]:
    """Score a policy document for privilege escalation potential."""
    score = 0
    reasons: list[str] = []
    granted: set[str] = set()

    for statement in policy_doc.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue
        actions = _actions_of(statement)
        granted.update(actions)
        resource = statement.get("Resource", "")
        resources = resource if isinstance(resource, list) else [resource]

        if "*" in actions or "*:*" in actions:
            score += 100
            reasons.append("Action '*' grants full administrator access")
        if "iam:*" in actions:
            score += 60
            reasons.append("Action 'iam:*' grants full IAM control")
        for action in actions:
            if action in DANGEROUS_ACTIONS:
                weight, why = DANGEROUS_ACTIONS[action]
                score += weight
                reasons.append(f"{action}: {why}")
        if "*" in resources and any(a in DANGEROUS_ACTIONS for a in actions):
            score += 10
            reasons.append("dangerous actions apply to Resource '*'")

    if "iam:passrole" in granted and granted & {"lambda:createfunction", "ec2:runinstances"}:
        score += 25
        reasons.append("PassRole plus a compute primitive is a classic escalation combo")

    return score, reasons


def policy_from_event(event: dict, iam_client) -> tuple[dict | None, str]:
    """Extract the policy document being granted, plus a label for alerts."""
    detail = event.get("detail", {})
    params = detail.get("requestParameters") or {}

    # Inline policies carry the document in the event itself.
    inline = params.get("policyDocument")
    if inline:
        if isinstance(inline, str):
            inline = json.loads(unquote_plus(inline))
        return inline, params.get("policyName", "inline policy")

    # Managed policies: fetch the default version document.
    arn = params.get("policyArn")
    if arn:
        if arn.endswith("AdministratorAccess"):
            return ({"Statement": [{"Effect": "Allow", "Action": "*",
                                     "Resource": "*"}]},
                    "AdministratorAccess")
        policy = iam_client.get_policy(PolicyArn=arn)["Policy"]
        version = iam_client.get_policy_version(
            PolicyArn=arn, VersionId=policy["DefaultVersionId"]
        )["PolicyVersion"]
        doc = version["Document"]
        if isinstance(doc, str):
            doc = json.loads(unquote_plus(doc))
        return doc, policy.get("PolicyName", arn)

    return None, detail.get("eventName", "unknown event")


def lambda_handler(event, context=None, iam_client=None, sns_client=None) -> dict:
    iam_client = iam_client or boto3.client("iam")
    sns_client = sns_client or boto3.client("sns")
    topic = os.environ.get("ALERT_TOPIC_ARN")

    policy_doc, label = policy_from_event(event, iam_client)
    if policy_doc is None:
        return {"status": "ignored", "reason": "no policy in event"}

    score, reasons = score_policy(policy_doc)
    detail = event.get("detail", {})
    actor = detail.get("userIdentity", {}).get("arn", "unknown actor")
    event_name = detail.get("eventName", "unknown")

    if score < ALERT_THRESHOLD:
        return {"status": "ok", "score": score, "policy": label}

    send_alert(
        sns_client, topic,
        f"[IAM Watch] Privilege escalation risk: {label} (score {score})",
        f"Event: {event_name}\nActor: {actor}\nPolicy: {label}\n"
        f"Risk score: {score}\nReasons:\n- " + "\n- ".join(reasons),
    )
    return {"status": "alert", "score": score, "policy": label,
            "reasons": reasons}
