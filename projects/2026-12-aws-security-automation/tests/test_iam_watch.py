"""Tests for the IAM privilege escalation watch."""

import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["ALERT_TOPIC_ARN"] = "arn:aws:sns:us-east-1:123456789012:alerts"

from src.iam_watch import lambda_handler, score_policy
from tests.fakes import FakeIAM, FakeSNS

READONLY = {"Statement": [{"Effect": "Allow",
                           "Action": ["s3:GetObject", "s3:ListBucket"],
                           "Resource": "*"}]}
ESCALATION_COMBO = {"Statement": [{"Effect": "Allow",
                                   "Action": ["iam:PassRole",
                                              "lambda:CreateFunction"],
                                   "Resource": "*"}]}


def attach_event(arn):
    return {"detail": {
        "eventName": "AttachUserPolicy",
        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/attacker"},
        "requestParameters": {"policyArn": arn, "userName": "victim"}}}


class TestScoring(unittest.TestCase):
    def test_admin_policy_scores_high(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "*",
                              "Resource": "*"}]}
        score, _ = score_policy(doc)
        self.assertGreaterEqual(score, 100)

    def test_readonly_scores_low(self):
        score, _ = score_policy(READONLY)
        self.assertLess(score, 40)

    def test_passrole_combo_flagged(self):
        score, reasons = score_policy(ESCALATION_COMBO)
        self.assertGreaterEqual(score, 40)
        self.assertTrue(any("combo" in r for r in reasons))


class TestHandler(unittest.TestCase):
    def test_administrator_access_attach_alerts(self):
        sns = FakeSNS()
        result = lambda_handler(
            attach_event("arn:aws:iam::aws:policy/AdministratorAccess"),
            iam_client=FakeIAM(), sns_client=sns)
        self.assertEqual(result["status"], "alert")
        self.assertEqual(len(sns.published), 1)

    def test_readonly_attach_is_quiet(self):
        arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
        iam = FakeIAM(policies={arn: ("ReadOnlyAccess", READONLY)})
        sns = FakeSNS()
        result = lambda_handler(attach_event(arn), iam_client=iam,
                                sns_client=sns)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(sns.published, [])

    def test_inline_escalation_policy_alerts(self):
        event = {"detail": {
            "eventName": "PutUserPolicy",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/attacker"},
            "requestParameters": {
                "policyName": "sneaky",
                "policyDocument": json.dumps(ESCALATION_COMBO)}}}
        sns = FakeSNS()
        result = lambda_handler(event, iam_client=FakeIAM(), sns_client=sns)
        self.assertEqual(result["status"], "alert")
        self.assertEqual(len(sns.published), 1)


if __name__ == "__main__":
    unittest.main()
