"""Tests for the S3 public access guardian."""

import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["ALERT_TOPIC_ARN"] = "arn:aws:sns:us-east-1:123456789012:alerts"

from src.s3_quarantine import acl_is_public, lambda_handler, policy_is_public
from tests.fakes import FakeS3, FakeSNS

PUBLIC_POLICY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::leaky-bucket/*"}]}
RESTRICTED_POLICY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::shared-bucket/*",
    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}}]}
EVENT = {"detail": {"eventName": "PutBucketPolicy",
                    "requestParameters": {"bucketName": "leaky-bucket"}}}


class TestPolicyDetection(unittest.TestCase):
    def test_public_policy_detected(self):
        self.assertTrue(policy_is_public(PUBLIC_POLICY))

    def test_org_restricted_policy_not_public(self):
        self.assertFalse(policy_is_public(RESTRICTED_POLICY))

    def test_public_acl_detected(self):
        grants = [{"Grantee": {"URI":
                    "http://acs.amazonaws.com/groups/global/AllUsers"},
                   "Permission": "READ"}]
        self.assertTrue(acl_is_public(grants))


class TestHandler(unittest.TestCase):
    def test_public_bucket_is_quarantined_and_alerted(self):
        s3 = FakeS3(policies={"leaky-bucket": PUBLIC_POLICY})
        sns = FakeSNS()
        result = lambda_handler(EVENT, s3_client=s3, sns_client=sns)
        self.assertEqual(result["status"], "quarantined")
        self.assertIn("leaky-bucket", s3.public_access_blocks)
        self.assertEqual(s3.policies["leaky-bucket"]["Statement"][0]["Effect"],
                         "Deny")
        self.assertEqual(len(sns.published), 1)
        self.assertIn("leaky-bucket", sns.published[0]["Subject"])

    def test_private_bucket_left_alone(self):
        event = {"detail": {"eventName": "PutBucketPolicy",
                            "requestParameters": {"bucketName": "safe-bucket"}}}
        s3 = FakeS3()
        sns = FakeSNS()
        result = lambda_handler(event, s3_client=s3, sns_client=sns)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(sns.published, [])

    def test_dry_run_alerts_without_changes(self):
        os.environ["DRY_RUN"] = "true"
        try:
            s3 = FakeS3(policies={"leaky-bucket": PUBLIC_POLICY})
            sns = FakeSNS()
            result = lambda_handler(EVENT, s3_client=s3, sns_client=sns)
            self.assertEqual(result["status"], "dry_run")
            self.assertNotIn("leaky-bucket", s3.public_access_blocks)
            self.assertEqual(len(sns.published), 1)
        finally:
            os.environ.pop("DRY_RUN", None)


if __name__ == "__main__":
    unittest.main()
