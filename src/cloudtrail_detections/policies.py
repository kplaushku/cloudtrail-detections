import json
import re
from collections.abc import Container
from ipaddress import ip_network
from typing import Any

from .events import listed, text

_ACCOUNT = re.compile(r"(?:arn:[^:]*:[^:]*:[^:]*:)?(\d{12})(?::.*)?")

# https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
_NARROWING = {
    "aws:principalaccount",
    "aws:principalarn",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceip",
    "aws:sourceorgid",
    "aws:sourceowner",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:userid",
    "kms:calleraccount",
    "s3:dataaccesspointaccount",
    "s3:dataaccesspointarn",
}


def statements(document: Any) -> list[dict[str, Any]]:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except (ValueError, RecursionError):
            return []
    if isinstance(document, dict) and "Statement" in document:
        document = document["Statement"]
    return [statement for statement in listed(document) if isinstance(statement, dict)]


def outsiders(document: Any, trusted: Container[str]) -> set[str]:
    found = set()
    for statement in statements(document):
        principal = statement.get("Principal")
        if isinstance(principal, dict):
            principal = listed(principal.get("AWS")) + listed(principal.get("CanonicalUser"))
        for name in filter(None, map(text, listed(principal))):
            # CloudFront origin access identities
            known = account_of(name) in trusted or name.startswith("arn:aws:iam::cloudfront:")
            if statement.get("Effect") == "Allow" and not known and not (name == "*" and _narrowed(statement, trusted)):
                found.add(name)
    return found


def controls_iam(document: Any) -> bool:
    for statement in statements(document):
        everywhere = "NotResource" in statement or "*" in listed(statement.get("Resource"))
        actions = {text(action).lower() for action in listed(statement.get("Action"))}
        spared = {text(action).lower() for action in listed(statement.get("NotAction"))}
        whole = spared.isdisjoint({"*", "iam:*"}) if "NotAction" in statement else actions & {"*", "*:*", "iam:*"}
        if statement.get("Effect") == "Allow" and everywhere and whole:
            return True
    return False


def account_of(principal: str) -> str | None:
    match = _ACCOUNT.fullmatch(principal)
    return match.group(1) if match else None


def is_internet(cidr: str) -> bool:
    """Same limits as S3: /8 for IPv4, /32 for IPv6."""
    try:
        network = ip_network(cidr, strict=False)
    except ValueError:
        return False
    return network.prefixlen < (8 if network.version == 4 else 32) and not network.is_private


def _narrowed(statement: dict[str, Any], trusted: Container[str]) -> bool:
    conditions = statement.get("Condition")
    if not isinstance(conditions, dict):
        return False
    for operator, tests in conditions.items():
        if "Not" in operator or operator.endswith("IfExists") or not isinstance(tests, dict):
            continue
        for key, values in tests.items():
            names = [text(value) for value in listed(values)]
            if key.lower() in _NARROWING and names and all(_known(name, trusted) for name in names):
                return True
    return False


def _known(name: str, trusted: Container[str]) -> bool:
    if account := account_of(name):
        return account in trusted
    return bool(name) and set("*?$").isdisjoint(name) and not is_internet(name)
