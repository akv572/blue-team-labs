"""Hand rolled fake AWS clients for local tests.

Each fake implements only the methods the Lambdas call, and records every
call so tests can assert on side effects. No moto, no network, no account.
"""

from __future__ import annotations

import json


class FakeS3:
    def __init__(self, policies=None, acls=None):
        self.policies = policies or {}       # bucket -> policy dict
        self.acls = acls or {}               # bucket -> grants list
        self.public_access_blocks = {}
        self.tags = {}
        self.calls = []

    def get_bucket_policy(self, Bucket):
        self.calls.append(("get_bucket_policy", Bucket))
        if Bucket not in self.policies:
            raise Exception("NoSuchBucketPolicy: no policy")
        return {"Policy": json.dumps(self.policies[Bucket])}

    def get_bucket_acl(self, Bucket):
        self.calls.append(("get_bucket_acl", Bucket))
        return {"Grants": self.acls.get(Bucket, [])}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.calls.append(("put_public_access_block", Bucket))
        self.public_access_blocks[Bucket] = PublicAccessBlockConfiguration

    def put_bucket_policy(self, Bucket, Policy):
        self.calls.append(("put_bucket_policy", Bucket))
        self.policies[Bucket] = json.loads(Policy)

    def put_bucket_tagging(self, Bucket, Tagging):
        self.calls.append(("put_bucket_tagging", Bucket))
        self.tags[Bucket] = Tagging


class FakeIAM:
    def __init__(self, policies=None):
        self.policies = policies or {}  # arn -> (name, document dict)

    def get_policy(self, PolicyArn):
        name, _ = self.policies[PolicyArn]
        return {"Policy": {"PolicyName": name, "DefaultVersionId": "v1"}}

    def get_policy_version(self, PolicyArn, VersionId):
        _, document = self.policies[PolicyArn]
        return {"PolicyVersion": {"Document": json.dumps(document)}}


class FakeSNS:
    def __init__(self):
        self.published = []

    def publish(self, TopicArn, Subject, Message):
        self.published.append({"TopicArn": TopicArn, "Subject": Subject,
                               "Message": Message})
        return {"MessageId": "fake-id"}
