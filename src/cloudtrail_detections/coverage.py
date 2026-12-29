from pathlib import Path

from .config import Config
from .engine import evaluate
from .events import Report
from .logs import read
from .rules import RULES

_DOCS = "https://stratus-red-team.cloud/attack-techniques/AWS"

MISSED = {
    "aws.credential-access.secretsmanager-batch-retrieve-secrets": "The recording has five BatchGetSecretValue calls "
    "that name a filter and not the secrets. AWS documents one GetSecretValue entry for each secret returned, which "
    "`secrets-read-in-bulk` would count, but the recording has none.",
    "aws.execution.ec2-launch-unusual-instances": "One refused RunInstances for a p2.xlarge. Whether a GPU instance is "
    "unusual depends on what the account runs, and there is no setting for that.",
    "aws.execution.ssm-send-command": "One SendCommand to three instances, as in any deployment or patch run.",
    "aws.execution.ssm-start-session": "Three sessions. A threshold that low would fire for anyone on call.",
    "aws.impact.bedrock-invoke-model": "Access to a model was requested and the model called, as a developer would. "
    "An account that should not use Bedrock is better served by a service control policy than by an alert.",
    "aws.lateral-movement.ec2-instance-connect": "Three SendSSHPublicKey calls. EC2 Instance Connect makes one for "
    "each connection.",
    "aws.persistence.lambda-layer-extension": "The layer added to the function belongs to the same account, so nothing "
    "in the event points outside.",
    "aws.persistence.lambda-overwrite-code": "One UpdateFunctionCode, as in every deployment. The event has a hash of "
    "the code and not the code.",
    "aws.persistence.sts-federation-token": "One GetFederationToken. Accounts with a sign-in portal of their own make "
    "this call for every user. In any other account a rule on it would be worth adding.",
}


def page(folder: Path, config: Config, report: Report) -> str:
    recordings = sorted(folder.glob("*.json"))
    if not recordings:
        report(f"{folder}: no .json file in this folder")
    rows, missed = [], []
    for recording in recordings:
        events = list(read([recording], report))
        fired = {alert.rule.id for alert in evaluate(events, RULES, config, report)}
        attack = f"[{recording.stem}]({_DOCS}/{recording.stem}/)"
        rules = ", ".join(f"`{rule.id}`" for rule in RULES if rule.id in fired)
        rows.append(f"| {attack} | {len(events)} | {rules or 'missed'} |")
        if not fired:
            missed.append(f"- {attack}: {MISSED.get(recording.stem, 'not explained yet.')}")
    return f"""\
# Coverage of recorded attacks

The rules raise an alert on {len(rows) - len(missed)} of the {len(rows)} AWS attacks for which Stratus Red Team has
published CloudTrail logs. This page is the output of

    python -m cloudtrail_detections coverage tests/data/stratus --config detections.example.toml

The recordings were at hand while the rules were written. The count shows that the rules work on real logs; it does not
predict how they would do on an attack that nobody has recorded. `instance-credentials-outside` needs a configuration
file, and without one the count is one lower.

| Attack | Events | Alerts from |
| --- | ---: | --- |
{"\n".join(rows)}

## Missed

{"\n".join(missed)}"""
