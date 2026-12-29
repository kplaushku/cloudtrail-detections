"""AWS Lambda handler: evaluates one hour of log files and publishes the alerts to SNS."""

import json
import os
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

from .config import Config, load
from .engine import Alert, evaluate
from .events import Event
from .logs import events_in
from .rules import RULES


def handler(event: dict[str, Any], _context: Any = None) -> dict[str, Any]:
    if "time" not in event:
        raise ValueError(
            'the event has no "time"; send {"time": "2026-12-29T11:00:00Z"} to evaluate the hour from 10:00'
        )
    evaluated = datetime.fromisoformat(event["time"]).astimezone(UTC).replace(minute=0, second=0) - timedelta(hours=1)
    config_file = os.environ.get("CONFIG_FILE")
    config = load(Path(config_file), {rule.id for rule in RULES}) if config_file else Config()
    bucket, prefix = os.environ["LOG_BUCKET"], os.environ.get("LOG_PREFIX", "AWSLogs/")
    s3, sns = boto3.client("s3"), boto3.client("sns")
    regions = list(_region_folders(s3, bucket, prefix))
    if not regions:
        raise ValueError(f"no CloudTrail folder below s3://{bucket}/{prefix}; LOG_PREFIX should end with AWSLogs/")
    problems: list[str] = []
    fresh: set[str] = set()

    def report(problem: str) -> None:
        print(problem)
        problems.append(problem)

    def events() -> Iterator[Event]:
        for hours_ago in range(int(os.environ.get("LOOKBACK_HOURS", "3")) + 1):
            for key in _log_files(s3, bucket, regions, evaluated - timedelta(hours=hours_ago)):
                try:
                    data = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
                except ClientError as error:
                    report(f"{key}: skipped, {error}")
                    continue
                for found in events_in(data, key, report):
                    if hours_ago == 0:
                        fresh.add(found.id)
                    yield found

    published = []
    for alert in evaluate(events(), RULES, config, report):
        if not fresh.isdisjoint(found.event_id for found in alert.evidence):
            try:
                _publish(sns, alert)
                published.append(alert.id)
            except ClientError as error:
                report(f"alert {alert.id} of rule {alert.rule.id} was not published: {error}")
    if problems:
        # fail after publishing, so the gap shows up in the Errors metric
        raise RuntimeError(f"{len(problems)} problems while evaluating {evaluated:%Y-%m-%dT%HZ}, first: {problems[0]}")
    return {"hour": f"{evaluated:%Y-%m-%dT%HZ}", "published": published}


def _publish(sns: Any, alert: Alert) -> None:
    attributes = {
        "alert_id": alert.id,
        "dedup_key": alert.dedup_key,
        "rule": alert.rule.id,
        "severity": alert.rule.severity,
    }
    sns.publish(
        TopicArn=os.environ["TOPIC_ARN"],
        Subject=f"[{alert.rule.severity}] {alert.rule.title}",
        Message=json.dumps(alert.as_dict()),
        MessageAttributes={name: {"DataType": "String", "StringValue": value} for name, value in attributes.items()},
    )


def _region_folders(s3: Any, bucket: str, folder: str) -> Iterator[str]:
    for child in _pages(s3, "CommonPrefixes", "Prefix", Bucket=bucket, Prefix=folder, Delimiter="/"):
        name = child.split("/")[-2]
        if folder.endswith("/CloudTrail/"):
            yield child
        elif re.fullmatch(r"CloudTrail|\d{12}|o-[a-z0-9]{10,32}", name):
            yield from _region_folders(s3, bucket, child)


def _log_files(s3: Any, bucket: str, regions: list[str], hour: datetime) -> Iterator[str]:
    for folder in regions:
        *_, account, _, region, _ = folder.split("/")
        prefix = f"{folder}{hour:%Y/%m/%d}/{account}_CloudTrail_{region}_{hour:%Y%m%dT%H}"
        yield from _pages(s3, "Contents", "Key", Bucket=bucket, Prefix=prefix)


def _pages(s3: Any, part: str, field: str, **query: str) -> Iterator[str]:
    for page in s3.get_paginator("list_objects_v2").paginate(**query):
        for item in page.get(part, []):
            yield item[field]
