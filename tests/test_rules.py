import copy
import json
import re
from collections.abc import Iterator
from pathlib import Path

import botocore.session
import pytest
from hypothesis import given
from hypothesis import strategies as st

from cloudtrail_detections import finders
from cloudtrail_detections import rules as catalogue
from cloudtrail_detections.config import Config
from cloudtrail_detections.engine import Threshold, evaluate
from cloudtrail_detections.events import Event, RecordError
from cloudtrail_detections.policies import controls_iam, outsiders
from cloudtrail_detections.rules import RULES

from .examples import CONFIG, EXAMPLES, ROOT, Example, call, events, ingress
from .recordings import RECORDINGS, STRATUS, conclude

BY_ID = {rule.id: rule for rule in RULES}


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda example: f"{example.rule}: {example.label}")
def test_example(example: Example):
    assert bool(conclude(events(example), [BY_ID[example.rule]], CONFIG)) is example.fires


@pytest.mark.parametrize("fires", [True, False], ids=["firing", "quiet"])
def test_every_rule_has_an_example(fires):
    assert {example.rule for example in EXAMPLES if example.fires is fires} == BY_ID.keys()


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.id)
def test_rule_tells_a_responder_what_they_need(rule):
    assert rule.severity in {"critical", "high", "medium", "low"}
    assert re.fullmatch(r"T\d{4}(\.\d{3})?", rule.technique)
    for sentence in (rule.why, rule.false_positives, rule.first_step):
        assert sentence.endswith(".")


def test_rule_ids_are_unique():
    assert len(BY_ID) == len(RULES)


def test_windows_can_be_halved():
    assert all(rule.detect.window % 2 == 0 for rule in RULES if isinstance(rule.detect, Threshold))


def test_a_rule_without_the_setting_it_needs_is_off():
    rule = BY_ID["instance-credentials-outside"]
    fires = next(example for example in EXAMPLES if example.rule == rule.id and example.fires)
    assert rule.is_off(Config())
    assert conclude(events(fires), [rule], Config()) == []


def test_api_names_exist():
    only_in_cloudtrail = {
        "organizations:AccountDepartedOrganization",
        "s3:DeleteAccountPublicAccessBlock",
        "s3:PutAccountPublicAccessBlock",
        "signin:ConsoleLogin",
    }
    source = "".join(Path(module.__file__).read_text() for module in (finders, catalogue))
    named = set(re.findall(r'"([a-z0-9-]+:[A-Z]\w+)"', source)) - only_in_cloudtrail
    session = botocore.session.get_session()
    services = {name.split(":")[0] for name in named}
    known = {f"{s}:{operation}" for s in services for operation in session.get_service_model(s).operation_names}
    assert len(named) > 40
    assert named <= known


anything = st.recursive(
    st.none() | st.booleans() | st.integers() | st.sampled_from(["", "*", "0.0.0.0/0", "{", "\ud800", "9" * 5000]),
    lambda inner: (
        st.lists(inner, max_size=3) | st.dictionaries(st.sampled_from(["items", "AWS", "x"]), inner, max_size=2)
    ),
    max_leaves=5,
)
SAMPLES = [record for recording in RECORDINGS.values() for record in recording]
SAMPLES += [record for example in EXAMPLES for record in example.records[:1]]


def places(value: object) -> Iterator[tuple]:
    keys = value.keys() if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ()
    for key in keys:
        yield value, key
        yield from places(value[key])


@st.composite
def damaged(draw) -> dict:
    record = copy.deepcopy(draw(st.sampled_from(SAMPLES)))
    for _ in range(draw(st.integers(1, 4))):
        container, key = draw(st.sampled_from(list(places(record))))
        container[key] = draw(anything)
    return record


@given(damaged())
def test_a_damaged_record_never_stops_a_rule(record):
    try:
        event = Event.parse(record)
    except RecordError:
        return
    for alert in conclude([event], RULES, CONFIG):
        json.dumps(alert.as_dict())


def test_a_record_that_breaks_a_rule_is_reported_and_the_others_are_evaluated():
    nested: list = []
    for _ in range(5000):
        nested = [nested]
    hostile = call("ec2:AuthorizeSecurityGroupIngress", {"ipPermissions": nested})
    problems = []
    records = [hostile, ingress(22, 22, "0.0.0.0/0"), call("iam:ListUsers", by=ROOT)]
    alerts = evaluate(map(Event.parse, records), RULES, CONFIG, problems.append)
    assert {alert.rule.id for alert in alerts} == {"port-opened-to-internet", "root-used"}
    assert len(problems) == 1
    assert problems[0].startswith(f"rule port-opened-to-internet skipped event {hostile['eventID']}")


statement = st.dictionaries(
    st.sampled_from(["Effect", "Principal", "Action", "NotAction", "Resource", "Condition"]),
    anything | st.just("Allow") | st.dictionaries(st.sampled_from(["StringEquals", "Null"]), anything),
)


@given(st.lists(statement | anything, max_size=3))
def test_a_policy_of_any_shape_can_be_read(statements):
    for document in ({"Statement": statements}, json.dumps({"Statement": statements}), statements):
        assert all(isinstance(name, str) for name in outsiders(document, frozenset()))
        assert controls_iam(document) in (True, False)


def test_recordings_hold_no_session_tokens():
    logs = "".join(path.read_text() for path in STRATUS.glob("*.json"))
    assert set(re.findall(r'"sessionToken": "([^"]*)"', logs)) == {"REDACTED"}
