import json
from collections.abc import Iterable
from pathlib import Path

import pytest
from hypothesis import strategies as st

from cloudtrail_detections.config import Config
from cloudtrail_detections.engine import Alert, Rule, evaluate
from cloudtrail_detections.events import Event

STRATUS = Path(__file__).parent / "data" / "stratus"
RECORDINGS = {path.stem: json.loads(path.read_text()) for path in sorted(STRATUS.glob("*.json"))}

ACCOUNT = "111122223333"
ACTORS = [f"arn:aws:iam::{ACCOUNT}:user/{name}" for name in ("alice", "mallory")]


def stamp(seconds: int) -> str:
    """A time on 29 December 2024, given in seconds after midnight."""
    return f"2024-12-29T{seconds // 3600:02}:{seconds // 60 % 60:02}:{seconds % 60:02}Z"


def conclude(events: Iterable[Event], rules: Iterable[Rule], config: Config) -> list[Alert]:
    return evaluate(events, rules, config, report=pytest.fail)


class Delivery(list):
    def __repr__(self) -> str:
        return "".join(
            f"\n  {r['eventTime'][11:19]} {r['eventName']} by {r['userIdentity']['arn'][-7:]} ({r['eventID'][:8]})"
            for r in self
        )


@st.composite
def deliveries(draw) -> Delivery:
    records = Delivery()
    for name in draw(st.lists(st.sampled_from(sorted(RECORDINGS)), min_size=1, max_size=5)):
        recording = RECORDINGS[name]
        times = [Event.parse(record).time for record in recording]
        lost = draw(st.sets(st.integers(0, len(recording) - 1), max_size=min(3, len(recording) - 1)))
        actor = draw(st.sampled_from(ACTORS))
        start = draw(st.integers(0, 4 * 3600))
        pace = draw(st.sampled_from([0, 1, 10, 60]))
        for position, (time, record) in enumerate(zip(times, recording, strict=True)):
            if position not in lost:
                changes = {
                    "eventTime": stamp(start + (time - min(times)) * pace),
                    "recipientAccountId": ACCOUNT,
                    "userIdentity": record["userIdentity"] | {"arn": actor},
                }
                records.append(record | changes)
    return records
