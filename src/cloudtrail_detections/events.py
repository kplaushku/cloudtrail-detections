from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

type Report = Callable[[str], None]

# Lambda event names carry an API version: AddPermission20150331v2
_API_VERSION = re.compile(r"20\d{6}(v\d+)?$")


class RecordError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Event:
    id: str
    time: int  # seconds since the epoch
    action: str
    record: dict[str, Any]

    @classmethod
    def parse(cls, record: Any) -> Event:
        if not isinstance(record, dict):
            raise RecordError("is not a JSON object")
        if str(record.get("eventVersion", "1")).split(".")[0] != "1":
            raise RecordError(f"has event version {record['eventVersion']}, only version 1 is understood")
        event_id, stamp = text(record.get("eventID")), text(record.get("eventTime"))
        if not event_id:
            raise RecordError("has no eventID")
        try:
            time = datetime.fromisoformat(stamp)
            time = time.astimezone(UTC) if time.tzinfo else time.replace(tzinfo=UTC)
        except (ValueError, OverflowError):
            raise RecordError(f"has no readable eventTime: {stamp!r}") from None
        if not 2013 <= time.year < 9999:
            raise RecordError(f"has an impossible eventTime: {stamp!r}")
        service = text(record.get("eventSource")).split(".")[0]
        name = text(record.get("eventName"))
        if service == "lambda":
            name = _API_VERSION.sub("", name)
        return cls(event_id, int(time.timestamp()), f"{service}:{name}", record)

    @property
    def identity(self) -> dict[str, Any]:
        value = self.record.get("userIdentity")
        return value if isinstance(value, dict) else {}

    @property
    def params(self) -> dict[str, Any]:
        value = self.record.get("requestParameters")
        return value if isinstance(value, dict) else {}

    @property
    def account(self) -> str:
        """Account the event happened in, not the caller's."""
        return text(self.record.get("recipientAccountId")) or text(self.identity.get("accountId")) or "unknown"

    @property
    def actor(self) -> str:
        for key in ("arn", "principalId", "invokedBy", "accountId"):
            if name := text(self.identity.get(key)):
                return name
        return "unknown"

    @property
    def principal(self) -> str:
        """IAM user or role behind a session."""
        return text(dig(self.identity, "sessionContext", "sessionIssuer", "arn")) or self.actor

    @property
    def source_ip(self) -> str:
        return text(self.record.get("sourceIPAddress"))

    @property
    def region(self) -> str:
        return text(self.record.get("awsRegion"))

    @property
    def error(self) -> str:
        return text(self.record.get("errorCode"))


def text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def dig(value: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def listed(value: Any) -> list[Any]:
    """EC2 wraps lists in {"items": [...]}."""
    if isinstance(value, dict) and "items" in value:
        value = value["items"]
    if value is None:
        return []
    return value if isinstance(value, list) else [value]
