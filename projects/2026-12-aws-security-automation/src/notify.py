"""Shared SNS alerting helper for the guardrail Lambdas."""

from __future__ import annotations


def send_alert(sns_client, topic_arn: str | None, subject: str, message: str) -> bool:
    """Publish an alert to SNS. Returns False when no topic is configured,
    so local runs and tests never fail on missing alert plumbing."""
    if not topic_arn:
        print(f"[alert] {subject}\n{message}")
        return False
    sns_client.publish(
        TopicArn=topic_arn,
        Subject=subject[:100],  # SNS subject limit
        Message=message,
    )
    return True
