"""Evaluates rules over sets of events, so order and duplicates do not matter."""

from __future__ import annotations

import hashlib
import json
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NamedTuple

from .config import Config
from .events import Event, Report

type Finder = Callable[[Event, Config], Iterable[str]]
type Subject = tuple[str, str]
type Anchor = tuple[int, str]
type Fact = tuple[Subject, str | int, Evidence]
type Finding = tuple[Subject, Anchor, set[Evidence]]

EVENTS_SHOWN = 10


class Evidence(NamedTuple):
    time: int
    event_id: str
    action: str
    actor: str
    source_ip: str
    region: str
    error: str
    detail: str


def _evidence(event: Event, config: Config, find: Finder) -> list[Evidence]:
    return [
        Evidence(event.time, event.id, event.action, event.actor, event.source_ip, event.region, event.error, detail)
        for detail in find(event, config)
    ]


@dataclass(frozen=True, slots=True)
class Match:
    """Every event in which `find` finds something."""

    find: Finder

    def facts(self, event: Event, config: Config) -> list[Fact]:
        return [((event.account, event.actor), "", found) for found in _evidence(event, config, self.find)]

    def conclude(self, facts: set[Fact]) -> Iterator[Finding]:
        for subject, _, found in facts:
            yield subject, (found.time, found.event_id), {found}


@dataclass(frozen=True, slots=True)
class Sequence:
    """`then` at most `within` seconds after `first`, for the same key."""

    first: Finder
    then: Finder
    key: Callable[[Event], Iterable[str]]
    within: int

    def facts(self, event: Event, config: Config) -> list[Fact]:
        return [
            ((event.account, key), role, found)
            for role, find in (("first", self.first), ("then", self.then))
            for found in _evidence(event, config, find)
            for key in self.key(event)
        ]

    def conclude(self, facts: set[Fact]) -> Iterator[Finding]:
        firsts: dict[Subject, list[Evidence]] = defaultdict(list)
        for subject, role, found in facts:
            if role == "first":
                firsts[subject].append(found)
        for known in firsts.values():
            known.sort()
        for subject, role, then in facts:
            if role == "then":
                known = firsts[subject]
                nearest = bisect_right(known, then.time, key=lambda first: first.time) - 1
                while nearest >= 0 and known[nearest].event_id == then.event_id:
                    nearest -= 1
                if nearest >= 0 and then.time - known[nearest].time <= self.within:
                    yield subject, (then.time, then.event_id), {known[nearest], then}


@dataclass(frozen=True, slots=True)
class Threshold:
    """At least `at_least` distinct values in one window. Windows overlap by half."""

    values: Finder
    at_least: int
    window: int

    def facts(self, event: Event, config: Config) -> list[Fact]:
        hop = self.window // 2
        latest = event.time // hop * hop
        return [
            ((event.account, event.actor), start, found)
            for found in _evidence(event, config, self.values)
            for start in (latest - hop, latest)
        ]

    def conclude(self, facts: set[Fact]) -> Iterator[Finding]:
        windows: dict[tuple[Subject, int], set[Evidence]] = defaultdict(set)
        for subject, start, found in facts:
            windows[subject, start].add(found)
        for (subject, start), inside in windows.items():
            if len({found.detail for found in inside}) >= self.at_least:
                yield subject, (start, ""), inside


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    severity: str
    technique: str
    why: str
    false_positives: str
    first_step: str
    detect: Match | Sequence | Threshold
    needs: str = ""

    def is_off(self, config: Config) -> bool:
        return bool(self.needs) and not getattr(config, self.needs)


@dataclass(frozen=True, slots=True)
class Alert:
    rule: Rule
    subject: Subject
    anchor: Anchor
    evidence: tuple[Evidence, ...]

    @property
    def id(self) -> str:
        return _digest(self.rule.id, *self.subject, *self.anchor)

    @property
    def dedup_key(self) -> str:
        """Groups the alerts of overlapping windows."""
        return _digest(self.rule.id, *self.subject)

    def as_dict(self) -> dict[str, Any]:
        account, subject = self.subject
        return {
            "id": self.id,
            "dedup_key": self.dedup_key,
            "rule": self.rule.id,
            "title": self.rule.title,
            "severity": self.rule.severity,
            "technique": self.rule.technique,
            "account": account,
            "subject": subject,
            "time": _iso(self.anchor[0]),
            "first_step": self.rule.first_step,
            "event_count": len({found.event_id for found in self.evidence}),
            "events": [found._asdict() | {"time": _iso(found.time)} for found in self.evidence[:EVENTS_SHOWN]],
        }


def evaluate(events: Iterable[Event], rules: Iterable[Rule], config: Config, report: Report) -> list[Alert]:
    facts: dict[Rule, set[Fact]] = {rule: set() for rule in rules if not rule.is_off(config)}
    for event in events:
        for rule, known in facts.items():
            try:
                contributed = rule.detect.facts(event, config)
            except Exception as error:  # a malformed record must not stop the other rules
                report(f"rule {rule.id} skipped event {event.id}: {error!r}")
                continue
            if contributed and event.principal not in config.exempt.get(rule.id, ()):
                known.update(contributed)
    # conflicting copies of an event are all kept
    evidence: dict[tuple[Rule, Subject, Anchor], set[Evidence]] = defaultdict(set)
    for rule, known in facts.items():
        for subject, anchor, found in rule.detect.conclude(known):
            evidence[rule, subject, anchor] |= found
    alerts = [Alert(*identity, tuple(sorted(found))) for identity, found in evidence.items()]
    return sorted(alerts, key=lambda alert: (alert.anchor[0], alert.id))


def _digest(*parts: str | int) -> str:
    # JSON keeps ("a", "bc") and ("ab", "c") apart
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:32]


def _iso(time: int) -> str:
    return datetime.fromtimestamp(time, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
