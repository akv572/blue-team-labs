# AWS Security Automation

Two lightweight guardrails for an AWS account, built on Lambda, EventBridge,
CloudTrail and SNS. One quarantines S3 buckets the moment they become public.
The other scores IAM policy grants for privilege escalation potential and
alerts within seconds.

```
CloudTrail API call
        |
        v
   EventBridge rule ----> Lambda ----> SNS alert
                              |
                              +--> remediation (S3 quarantine)
```

## Guardrail 1: S3 public access guardian

Triggered on `PutBucketPolicy`, `PutBucketAcl` and
`DeletePublicAccessBlock`. It checks the bucket policy and ACL:

* A policy allowing `Principal: "*"` without a restrictive condition
  (org ID, VPC endpoint, principal ARN) counts as public. Org restricted
  sharing is left alone.
* ACL grants to the AllUsers or AuthenticatedUsers groups count as public.

When a bucket is public, the function enables Block Public Access, replaces
the policy with an explicit deny for anonymous access, tags the bucket
`quarantined=true`, and sends an SNS alert. Set `DRY_RUN=true` (the template
default) to alert without changing anything while you tune exceptions.

## Guardrail 2: IAM privilege escalation watch

Triggered on `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`,
`PutRolePolicy`, `CreatePolicyVersion` and `AddUserToGroup`. The policy
being granted is scored against a catalogue of escalation prone permissions:
full admin (`Action: "*"`), `iam:*`, `iam:PassRole` plus a compute primitive,
policy rewriting, credential minting, and friends. Scores at or above the
threshold raise an SNS alert naming the actor, the policy and the specific
reasons. A ReadOnlyAccess attach scores 0 and stays quiet.

This one is a detection aid, not a preventive control: it tells you fast
that someone granted dangerous permissions, so a human can judge whether it
was authorised.

## Scope

Built and tested locally against mocked AWS clients (12 unit tests, sample
CloudTrail events included). It has not been deployed to a live account yet;
the CloudFormation template is included so deployment is a zip, an upload
and one stack create. In a real account I would run the S3 guardian in dry
run mode first and review alerts before letting it remediate.

## Deploy

```bash
# 1. Package the code
zip -r aws-security-automation.zip src

# 2. Upload to a deployment bucket you control
aws s3 cp aws-security-automation.zip s3://YOUR-DEPLOY-BUCKET/

# 3. Deploy the stack (dry run on by default)
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name aws-security-automation \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides \
      AlertEmail=you@example.com \
      CodeBucket=YOUR-DEPLOY-BUCKET

# 4. Confirm the SNS email subscription, watch alerts for a week,
#    then redeploy with DryRun=false to enable quarantine.
```

Note: CloudTrail management events must be enabled for EventBridge to see
these API calls (the default trail in most accounts covers this).

## Test locally

```bash
python -m unittest discover -s tests -v
```

Sample events in `samples/` show the exact CloudTrail shapes the handlers
consume. Example run against them:

```
S3 event -> {'status': 'quarantined', 'bucket': 'leaky-bucket', ...}
SNS alert: [S3 Guardian] Public bucket leaky-bucket has been quarantined
IAM admin attach -> {'status': 'alert', 'score': 100, 'policy': 'AdministratorAccess'}
IAM readonly attach -> {'status': 'ok', 'score': 0, 'policy': 'ReadOnlyAccess'}
```

## Project structure

```
├── template.yaml          # CloudFormation: Lambdas, EventBridge, SNS, roles
├── src/
│   ├── s3_quarantine.py   # S3 public access guardian
│   ├── iam_watch.py       # IAM privilege escalation watch
│   └── notify.py          # shared SNS alerting
├── samples/               # sample CloudTrail events
└── tests/                 # unit tests with hand rolled fake AWS clients
```

*Part of the [Blue Team Labs](https://github.com/akv572/blue-team-labs) series.*
