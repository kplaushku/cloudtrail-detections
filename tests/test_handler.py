import gzip
import json
from collections.abc import Callable
from itertools import count

import boto3
import pytest
from moto import mock_aws

from cloudtrail_detections.config import ConfigError
from cloudtrail_detections.handler import handler
from cloudtrail_detections.rules import RULES

from .examples import ALICE, STRANGER, call, login, snapshot, stop
from .recordings import ACCOUNT, RECORDINGS

BUCKET = "trail-logs"
HOUR = 3600
files = count()


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("LOG_BUCKET", BUCKET)
    for name in ("LOG_PREFIX", "CONFIG_FILE", "LOOKBACK_HOURS"):
        monkeypatch.delenv(name, raising=False)
    with mock_aws():
        boto3.client("s3").create_bucket(Bucket=BUCKET)
        topic = boto3.client("sns").create_topic(Name="alerts")["TopicArn"]
        monkeypatch.setenv("TOPIC_ARN", topic)
        yield


@pytest.fixture
def inbox(aws) -> Callable[[], list[dict]]:
    sqs, sns = boto3.client("sqs"), boto3.client("sns")
    queue = sqs.create_queue(QueueName="pager")["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sns.subscribe(TopicArn=sns.list_topics()["Topics"][0]["TopicArn"], Protocol="sqs", Endpoint=arn)

    def read() -> list[dict]:
        received = []
        while batch := sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10).get("Messages"):
            for message in batch:
                received.append(json.loads(message["Body"]))
                sqs.delete_message(QueueUrl=queue, ReceiptHandle=message["ReceiptHandle"])
        return received

    return read


def deliver(
    time: str, *records: dict, region: str = "eu-south-1", folder: str = f"AWSLogs/{ACCOUNT}", data: bytes = b""
):
    day, clock = time.split("T")
    account = folder.split("/")[-1]
    name = f"{account}_CloudTrail_{region}_{day.replace('-', '')}T{clock.replace(':', '')}Z_{next(files):016}.json.gz"
    key = f"{folder}/CloudTrail/{region}/{day.replace('-', '/')}/{name}"
    data = data or gzip.compress(json.dumps({"Records": records}).encode())
    boto3.client("s3").put_object(Bucket=BUCKET, Key=key, Body=data)


def run(hour: int) -> list[str]:
    """Invokes the handler as a schedule would, ten minutes after an hour of 29 December 2024 has ended."""
    return handler({"time": f"2024-12-29T{hour + 1:02}:10:00Z"})["published"]


def test_publishes_an_alert_that_a_subscriber_can_filter_and_group(inbox):
    deliver("2024-12-29T10:05", *RECORDINGS["aws.defense-evasion.cloudtrail-stop"])
    (alert_id,) = run(10)
    (notice,) = inbox()
    alert = json.loads(notice["Message"])
    assert alert["rule"] == "trail-disabled"
    assert notice["Subject"] == "[high] CloudTrail stopped, deleted or narrowed"
    attributes = {name: value["Value"] for name, value in notice["MessageAttributes"].items()}
    assert attributes == {
        "alert_id": alert_id,
        "dedup_key": alert["dedup_key"],
        "rule": "trail-disabled",
        "severity": "high",
    }
    assert alert["id"] == alert_id


def test_running_an_hour_again_publishes_the_same_ids(inbox):
    for minute, name in enumerate(sorted(RECORDINGS), 10):
        deliver(f"2024-12-29T10:{minute}", *RECORDINGS[name])
    first = run(10)
    assert len(first) > 30
    assert run(10) == first
    ids = [json.loads(notice["Message"])["id"] for notice in inbox()]
    assert sorted(ids) == sorted(first * 2)


def test_a_file_that_turns_up_later_adds_alerts_and_renames_none(aws):
    deliver("2024-12-29T10:05", stop(9 * HOUR + 3500))
    before = run(10)
    deliver("2024-12-29T10:50", login(ALICE, "No", at=9 * HOUR + 3400))
    assert set(before) < set(run(10))


def test_finds_a_sequence_whose_start_was_delivered_hours_before_its_end(inbox):
    deliver("2024-12-29T08:05", login(ALICE, "No", at=8 * HOUR))
    deliver("2024-12-29T11:40", stop(8 * HOUR + 1800))
    run(11)
    assert "trail-disabled-after-login-without-mfa" in {json.loads(notice["Message"])["rule"] for notice in inbox()}


def test_publishes_an_alert_in_the_hour_that_completes_it_and_not_in_the_next(aws):
    deliver("2024-12-29T10:05", stop(10 * HOUR))
    assert [len(run(hour)) for hour in (9, 10, 11, 12)] == [0, 1, 0, 0]


def test_reads_every_region_and_account_of_an_organization_and_nothing_else(aws, monkeypatch):
    organization = "AWSLogs/o-exampleorgid"
    deliver("2024-12-29T10:05", stop(0), region="us-east-1", folder=f"{organization}/{ACCOUNT}")
    deliver("2024-12-29T10:05", snapshot("add", userId=STRANGER), folder=f"{organization}/{STRANGER}")
    for folder in ("CloudTrail-Digest", "Config", "vpcflowlogs"):
        day = f"{organization}/{ACCOUNT}/{folder}/us-east-1/2024/12/29"
        name = f"{ACCOUNT}_CloudTrail_us-east-1_20241229T1005Z_x.json.gz"
        boto3.client("s3").put_object(Bucket=BUCKET, Key=f"{day}/{name}", Body=b"not a log")
    opened = []
    session = boto3.Session()
    session.events.register(
        "provide-client-params.s3.ListObjectsV2", lambda params, **_: opened.append(params["Prefix"])
    )
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", session)
    assert len(run(10)) == 2
    services = {prefix.split("/")[3] for prefix in opened if prefix.count("/") > 3}
    assert services == {"CloudTrail"}


def test_an_unreadable_file_fails_the_run_after_the_rest_was_published(inbox):
    deliver("2024-12-29T10:05", data=b"\x1f\x8b broken")
    deliver("2024-12-29T10:06", stop(0))
    with pytest.raises(RuntimeError, match=r"1 problems while evaluating 2024-12-29T10Z, first: AWSLogs/.*skipped"):
        run(10)
    assert len(inbox()) == 1


def test_an_alert_that_cannot_be_published_does_not_hold_back_the_others(inbox):
    huge = call("cloudtrail:StopLogging") | {"userIdentity": {"arn": "x" * 300_000}}
    deliver("2024-12-29T10:05", huge, stop(0))
    with pytest.raises(RuntimeError, match="of rule trail-disabled was not published"):
        run(10)
    assert len(inbox()) == 1


def test_a_mistake_in_the_settings_is_explained(aws, monkeypatch, tmp_path):
    with pytest.raises(ValueError, match='the event has no "time"'):
        handler({})
    with pytest.raises(ValueError, match=f"no CloudTrail folder below s3://{BUCKET}/AWSLogs/"):
        run(10)
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "gone.toml"))
    with pytest.raises(ConfigError, match="No such file"):
        run(10)


def test_every_title_fits_in_a_subject():
    assert all(len(f"[{rule.severity}] {rule.title}") < 100 for rule in RULES)
