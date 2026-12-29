from collections.abc import Iterable
from itertools import count

from hypothesis import find, given
from hypothesis import strategies as st

from cloudtrail_detections.config import Config
from cloudtrail_detections.engine import EVENTS_SHOWN, Alert, Match, Rule, Sequence, Threshold
from cloudtrail_detections.events import Event, listed
from cloudtrail_detections.rules import RULES

from .examples import CONFIG
from .recordings import ACCOUNT, ACTORS, Delivery, conclude, deliveries

HOUR = 3600
WINDOW = 600
ENOUGH = 8


def called(*actions):
    return lambda event, _: [event.action] if event.action in actions else ()


def targets(event: Event, _: Config) -> list[str]:
    return [event.params[key] for key in ("secretId", "instanceId") if key in event.params]


def instances(event: Event) -> list[str]:
    bare = event.params.get("instanceId")
    return [bare] if bare else [item["instanceId"] for item in listed(event.params.get("instancesSet"))]


def rule(name: str, detect: Match | Sequence | Threshold) -> Rule:
    return Rule(name, name, "low", "T0000", "", "", "look", detect)


DENIED = rule("denied", Match(lambda event, _: [event.error] if event.error else ()))
RESTARTED = rule("restarted", Sequence(called("ec2:StopInstances"), called("ec2:StartInstances"), instances, HOUR))
DUMPED = rule("dumped", Threshold(targets, ENOUGH, WINDOW))


def alerts(records: Delivery) -> list[Alert]:
    return conclude(map(Event.parse, records), RULES, CONFIG)


@given(deliveries(), st.randoms(use_true_random=False))
def test_order_changes_nothing(records, random):
    expected = alerts(records)
    random.shuffle(records)
    assert alerts(records) == expected


@given(deliveries(), st.randoms(use_true_random=False))
def test_duplicates_change_nothing(records, random):
    again = records + random.choices(records, k=random.randint(1, 60))
    random.shuffle(again)
    assert alerts(again) == alerts(records)


@given(deliveries(), deliveries())
def test_late_events_never_remove_or_rename_an_alert(on_time, late):
    after = {alert.id: alert for alert in alerts(on_time + late)}
    for alert in alerts(on_time):
        later = after[alert.id]
        assert (later.rule, later.subject, later.anchor) == (alert.rule, alert.subject, alert.anchor)
        assert later.dedup_key == alert.dedup_key


def test_random_deliveries_reach_every_kind_of_rule():
    kinds = {Match, Sequence, Threshold}
    find(deliveries(), lambda records: {type(alert.rule.detect) for alert in alerts(records)} == kinds)


ids = count()


def made(action: str, time: int, actor: str = ACTORS[0], **params) -> Event:
    record = {"recipientAccountId": ACCOUNT, "userIdentity": {"arn": actor}, "requestParameters": params}
    return Event(f"event-{next(ids)}", time, action, record)


def read(times: list[int], names: Iterable[int] | None = None) -> list[Event]:
    names = range(len(times)) if names is None else names
    return [made("secretsmanager:GetSecretValue", t, secretId=f"s{n}") for t, n in zip(times, names, strict=True)]


around_half_hours = st.builds(lambda half_hours, off: half_hours * 1800 + off, st.integers(0, 5), st.integers(-1, 1))


@given(st.lists(around_half_hours, max_size=6), st.lists(around_half_hours, max_size=6))
def test_a_sequence_fires_when_the_first_event_is_at_most_an_hour_older(stops, starts):
    events = [made("ec2:StopInstances", time, instanceId="i-1") for time in stops]
    events += [made("ec2:StartInstances", time, instanceId="i-1") for time in starts]
    fired = [alert.anchor[0] for alert in conclude(events, [RESTARTED], Config())]
    assert fired == sorted(start for start in starts if any(start - HOUR <= stop <= start for stop in stops))


def test_the_evidence_of_a_sequence_is_the_nearest_earlier_event():
    events = [made("ec2:StopInstances", time, instanceId="i-1") for time in (10, 30, 20, 50)]
    (alert,) = conclude([*events, made("ec2:StartInstances", 40, instanceId="i-1")], [RESTARTED], Config())
    assert [found.time for found in alert.evidence] == [30, 40]


def test_a_sequence_needs_the_same_key():
    events = [made("ec2:StopInstances", 0, instanceId="i-1"), made("ec2:StartInstances", 1, instanceId="i-2")]
    assert conclude(events, [RESTARTED], Config()) == []


def test_one_event_is_not_a_sequence_by_itself():
    anything = rule("anything", Sequence(called("ec2:StopInstances"), called("ec2:StopInstances"), instances, HOUR))
    assert conclude([made("ec2:StopInstances", 0, instanceId="i-1")], [anything], Config()) == []


@given(st.integers(0, 5000), st.lists(st.integers(0, WINDOW // 2), min_size=ENOUGH, max_size=ENOUGH))
def test_a_burst_no_longer_than_half_a_window_always_fires(start, offsets):
    assert conclude(read([start + offset for offset in offsets]), [DUMPED], Config())


@given(st.integers(0, 5000), st.lists(st.integers(0, WINDOW), min_size=2 * ENOUGH - 1, max_size=2 * ENOUGH - 1))
def test_twice_the_threshold_less_one_always_fires_within_a_whole_window(start, offsets):
    assert conclude(read([start + offset for offset in offsets]), [DUMPED], Config())


@given(st.lists(st.integers(0, 5 * WINDOW), max_size=60))
def test_a_threshold_never_fires_without_enough_values_within_one_window(times):
    crowded = any(sum(time <= other < time + WINDOW for other in times) >= ENOUGH for time in times)
    assert crowded or not conclude(read(times), [DUMPED], Config())


def test_a_threshold_counts_values_and_not_events():
    assert conclude(read([0] * 100, range(0, 700, 7)), [DUMPED], Config())
    assert conclude(read([0] * 100, [n % (ENOUGH - 1) for n in range(100)]), [DUMPED], Config()) == []


def test_a_threshold_does_not_add_up_two_actors():
    half = ENOUGH // 2
    events = [made("ssm:GetParameter", 0, ACTORS[n < half], secretId=str(n)) for n in range(ENOUGH)]
    assert conclude(events, [DUMPED], Config()) == []


def test_overlapping_windows_are_two_alerts_with_one_dedup_key():
    first, second = conclude(read([WINDOW] * ENOUGH), [DUMPED], Config())
    assert first.id != second.id
    assert first.dedup_key == second.dedup_key


def test_two_events_in_one_second_are_two_alerts_with_one_dedup_key():
    events = [Event(name, 0, "iam:CreateUser", {"errorCode": "AccessDenied"}) for name in ("e", "f")]
    first, second = conclude(events, [DENIED], Config())
    assert first.id != second.id
    assert first.dedup_key == second.dedup_key


def test_an_exempt_role_is_ignored_in_all_its_sessions():
    role = f"arn:aws:iam::{ACCOUNT}:role/deploy"
    identity = {"arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/deploy/run-7", "sessionContext": {}}
    identity["sessionContext"]["sessionIssuer"] = {"arn": role}
    denied = Event("e", 0, "iam:CreateUser", {"userIdentity": identity, "errorCode": "AccessDenied"})
    assert conclude([denied], [DENIED], Config())
    assert conclude([denied], [DENIED], Config(exempt={"denied": frozenset({role})})) == []
    assert conclude([denied], [DENIED], Config(exempt={"dumped": frozenset({role})}))


def test_an_alert_counts_all_its_events_and_shows_the_first_ones():
    alert = conclude(read(list(range(25))), [DUMPED], Config())[0].as_dict()
    assert alert["event_count"] == 25
    assert [shown["time"][-3:-1] for shown in alert["events"]] == [f"{n:02}" for n in range(EVENTS_SHOWN)]


def test_copies_of_an_event_that_disagree_support_the_same_alert():
    real = Event("e", 0, "iam:CreateUser", {"errorCode": "AccessDenied", "sourceIPAddress": "198.51.100.7"})
    forged = Event("e", 0, "iam:CreateUser", {"errorCode": "AccessDenied", "sourceIPAddress": "192.0.2.1"})
    (alone,), (both,) = conclude([real], [DENIED], Config()), conclude([forged, real], [DENIED], Config())
    assert alone.id == both.id
    assert {found.source_ip for found in both.evidence} == {"198.51.100.7", "192.0.2.1"}
