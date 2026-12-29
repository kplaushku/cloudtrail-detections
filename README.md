# cloudtrail-detections

[![ci](https://github.com/kplaushku/cloudtrail-detections/actions/workflows/ci.yml/badge.svg)](https://github.com/kplaushku/cloudtrail-detections/actions/workflows/ci.yml)

Detection rules for AWS CloudTrail, written and tested as code. Runs on the command line or as an AWS Lambda function.

CloudTrail delivers log files late, out of order and sometimes twice. The alerts and their ids are the same regardless of
the order, and a late file can only add alerts.

## Quick start

Requires [uv](https://docs.astral.sh/uv/). The package itself has no dependencies.

```sh
git clone https://github.com/kplaushku/cloudtrail-detections
cd cloudtrail-detections
uv run --no-dev python -m cloudtrail_detections run tests/data/stratus --config detections.example.toml
```

This evaluates the recorded attacks in the repository and prints one JSON alert per line, 38 in all. To evaluate your own
logs:

```sh
aws s3 sync s3://BUCKET/AWSLogs/ACCOUNT/CloudTrail/REGION/2026/12/29/ logs/
uv run --no-dev python -m cloudtrail_detections run logs/ --config detections.toml
```

An alert looks like this:

```json
{
    "id": "848b142dc59e4eda00fba8af75f56f08",
    "dedup_key": "a010f164476603b3a13a29a6be2a68e6",
    "rule": "organization-left",
    "title": "Account leaving its organization",
    "severity": "critical",
    "technique": "T1666",
    "account": "307578594326",
    "subject": "arn:aws:sts::307578594326:assumed-role/stratus-red-team-leave-org-role/aws-go-sdk-1722587398902687000",
    "time": "2024-08-02T08:30:00Z",
    "first_step": "Call the owner of the management account. If it was refused, look at the identity that tried.",
    "event_count": 1,
    "events": [
        {
            "time": "2024-08-02T08:30:00Z",
            "event_id": "16903cbd-fdff-4818-82f2-d66ad09aaf57",
            "action": "organizations:LeaveOrganization",
            "actor": "arn:aws:sts::307578594326:assumed-role/stratus-red-team-leave-org-role/aws-go-sdk-1722587398902687000",
            "source_ip": "252.5.222.230",
            "region": "euiso-south-3r",
            "error": "AccessDenied",
            "detail": ""
        }
    ]
}
```

| Exit code | Meaning |
| --- | --- |
| 0 | All files were read |
| 1 | A file or record was skipped, its name is on standard error |
| 2 | Invalid usage or configuration |

## Rules

```
$ uv run python -m cloudtrail_detections rules
root-used                               high      T1078.004  Root user active
console-login-without-mfa               medium    T1078.004  Console sign-in without MFA
trail-disabled                          high      T1685.002  CloudTrail stopped, deleted or narrowed
trail-disabled-after-login-without-mfa  critical  T1685.002  CloudTrail disabled within an hour of a sign-in without MFA
protection-disabled                     high      T1685      Security service or account-wide protection turned off
organization-left                       critical  T1666      Account leaving its organization
credential-for-another-user             medium    T1098.001  Access key or password set for another user
admin-rights-granted                    high      T1098.003  Administrator rights granted
role-trust-opened                       high      T1098.003  Role can be assumed from an unknown account
resource-policy-opened                  high      T1098      Bucket, key, secret or function opened to an unknown account
identity-provider-added                 high      T1484.002  Account trusts a new identity provider
data-shared-outside                     high      T1537      Snapshot, image or volume shared with an unknown account
port-opened-to-internet                 medium    T1686.001  Port opened to the internet
kms-key-destroyed                       high      T1485      KMS key scheduled for deletion or its material deleted
instance-credentials-outside            critical  T1552.005  Instance credentials used from outside
instance-restarted-with-new-user-data   high      T1651      Instance restarted with new user data
secrets-read-in-bulk                    high      T1555.006  Many secrets requested by one identity
access-denied-burst                     medium    T1580      One identity refused many different calls
```

Technique ids refer to MITRE ATT&CK 20.2.

27 of 36 recorded attacks raise an alert. The recordings are the CloudTrail logs published by
[Stratus Red Team](https://github.com/DataDog/stratus-red-team). They were available while the rules were written.
[docs/coverage.md](docs/coverage.md) lists the result for each attack and the reasons for the misses.

## Configuration

Copy [detections.example.toml](detections.example.toml) and pass it with `--config`.

| Setting | Description |
| --- | --- |
| `trusted_accounts` | Your own accounts and those you work with |
| `instance_networks` | Egress addresses of your EC2 instances. Without it `instance-credentials-outside` is disabled |
| `[exempt]` | IAM users and roles to ignore, per rule |

## AWS Lambda

`cloudtrail_detections.handler.handler` evaluates the files delivered in the last hour, together with the three hours
before, and publishes each alert to an SNS topic. Trigger it with an EventBridge schedule at ten minutes past the hour
and set the asynchronous retries to 0.

| Variable | Description |
| --- | --- |
| `LOG_BUCKET` | Bucket of the trail |
| `TOPIC_ARN` | SNS topic for the alerts |
| `LOG_PREFIX` | Prefix of `AWSLogs/` in the bucket, default `AWSLogs/` |
| `CONFIG_FILE` | Configuration file in the deployment package |
| `LOOKBACK_HOURS` | Previous hours to read again, default 3 |

Required permissions: `s3:ListBucket`, `s3:GetObject`, `sns:Publish`, and `kms:Decrypt` for encrypted logs. Organization
trails are supported. If a file cannot be read, the function publishes the other alerts and then fails.

## How it works

Each event is reduced to facts, which are collected in sets. Alerts are derived from the sets, so order and duplicates
have no effect. There are three types of rule:

- `Match`: a single event.
- `Sequence`: an event after another one with the same key, within a time limit.
- `Threshold`: a number of distinct values within a window. Windows are fixed and overlap by half.

The id of an alert is a hash of rule, account, subject and event or window. Alerts with the same `dedup_key` belong
together.

To add a rule, write a finder in [finders.py](src/cloudtrail_detections/finders.py), register it in
[rules.py](src/cloudtrail_detections/rules.py) and add a positive and a negative example to
[tests/examples.py](tests/examples.py). The design decisions are in [docs/decisions](docs/decisions).

## Benchmark

`uv run python scripts/measure.py` on an Apple M5, Python 3.12:

- Order: 933 events in 1,000 random deliveries with duplicates and late files gave one distinct output.
- Throughput: 45,000 events per second on one core.

## Limitations

- No false positive rate. Run the rules on a month of your own logs before connecting them to a pager.
- Not tested on a live AWS account. The Lambda function is tested with [moto](https://github.com/getmoto/moto).
- No rules for missing events or for unusual behavior.
- Thresholds are per session and can be evaded by slow or distributed requests.
- Only management events are evaluated. Bucket ACLs, queue policies and topic policies are not checked, and neither are
  OpenID Connect providers in trust policies.

## Related projects

- [Amazon GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html) detects several of
  these attacks and should be enabled first.
- [Sigma](https://github.com/SigmaHQ/sigma) is a rule format with converters for many SIEMs.
- [panther-analysis](https://github.com/panther-labs/panther-analysis) contains more than 130 CloudTrail rules for
  Panther.
- [Matano](https://github.com/matanolabs/matano) is a security data lake with Python detections.

## License

[MIT](LICENSE). The recordings in [tests/data/stratus](tests/data/stratus) are by Datadog, Apache License 2.0, see
[NOTICE](tests/data/stratus/NOTICE).
