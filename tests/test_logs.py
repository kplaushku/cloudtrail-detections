import gzip
import json

import pytest

from cloudtrail_detections.events import Event, RecordError
from cloudtrail_detections.logs import events_in, read

GOOD = {"eventID": "a", "eventTime": "2024-07-31T13:06:24Z", "eventSource": "iam.amazonaws.com", "eventName": "GetUser"}


def parse(data: bytes) -> tuple[list[str], list[str]]:
    problems = []
    return [event.id for event in events_in(data, "file", problems.append)], problems


@pytest.mark.parametrize("wrap", [lambda records: {"Records": records}, lambda records: records])
@pytest.mark.parametrize("pack", [bytes, gzip.compress])
def test_reads_log_files_and_bare_lists_compressed_or_not(wrap, pack):
    assert parse(pack(json.dumps(wrap([GOOD])).encode())) == (["a"], [])


@pytest.mark.parametrize(
    "data",
    [b"", b"{", b"\xff\xfe", b"\x1f\x8b broken", gzip.compress(b"[]")[:-9], b"[" * 200_000, b"7", b'{"Records": 7}'],
)
def test_reports_a_file_that_is_not_a_log(data):
    events, problems = parse(data)
    assert events == []
    assert len(problems) == 1
    assert problems[0].startswith("file: skipped")


@pytest.mark.parametrize(
    "bad",
    [
        7,
        GOOD | {"eventID": None},
        GOOD | {"eventVersion": "2.0"},
        GOOD | {"eventTime": "yesterday"},
        GOOD | {"eventTime": "0001-01-01T00:00:00Z"},
        GOOD | {"eventTime": "9999-12-31T23:59:59-23:59"},
    ],
)
def test_reports_a_bad_record_and_reads_the_next(bad):
    events, problems = parse(json.dumps([bad, GOOD]).encode())
    assert events == ["a"]
    assert len(problems) == 1
    assert problems[0].startswith("file: record 1 skipped, it ")


def test_ignores_the_digest_files_that_sit_next_to_the_logs():
    assert parse(b'{"digestS3Object": "AWSLogs/111122223333/CloudTrail-Digest/x.json.gz", "logFiles": []}') == ([], [])


def test_finds_logs_in_nested_folders_and_reports_what_it_cannot_open(tmp_path):
    nested = tmp_path / "AWSLogs" / "2024"
    nested.mkdir(parents=True)
    (nested / "one.json.gz").write_bytes(gzip.compress(json.dumps({"Records": [GOOD]}).encode()))
    (nested / "readme.txt").write_text("not a log")
    (tmp_path / "empty").mkdir()
    problems = []
    found = [event.id for event in read([tmp_path, tmp_path / "gone.json", tmp_path / "empty"], problems.append)]
    assert found == ["a"]
    assert len(problems) == 2


def test_reads_a_time_without_a_zone_as_utc():
    assert Event.parse(GOOD | {"eventTime": "2024-07-31T13:06:24"}).time == Event.parse(GOOD).time == 1722431184


def test_converts_a_time_with_an_offset_to_utc():
    assert Event.parse(GOOD | {"eventTime": "2024-07-31T15:06:24+02:00"}).time == Event.parse(GOOD).time


def test_drops_the_api_version_that_lambda_adds_to_event_names():
    named = GOOD | {"eventSource": "lambda.amazonaws.com", "eventName": "AddPermission20150331v2"}
    assert Event.parse(named).action == "lambda:AddPermission"


def test_a_record_without_identity_or_parameters_is_still_an_event():
    event = Event.parse(GOOD)
    assert (event.actor, event.principal, event.account, event.params, event.error) == ("unknown",) * 3 + ({}, "")
    with pytest.raises(RecordError, match="not a JSON object"):
        Event.parse([])
