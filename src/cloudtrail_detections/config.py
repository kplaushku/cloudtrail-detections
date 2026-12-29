import re
import tomllib
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Any

from .policies import is_internet

_PRINCIPAL = re.compile(r"arn:aws[\w-]*:iam::\d{12}:(root|(user|role)/.+)")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Config:
    trusted_accounts: frozenset[str] = frozenset()
    instance_networks: tuple[IPv4Network | IPv6Network, ...] = ()
    exempt: Mapping[str, frozenset[str]] = field(default_factory=dict)


def load(path: Path, rule_ids: Collection[str]) -> Config:
    try:
        return _parse(tomllib.loads(path.read_text(encoding="utf-8")), rule_ids)
    except OSError as error:
        raise ConfigError(f"{path}: {error.strerror}") from None
    except ValueError as error:
        raise ConfigError(f"{path}: {error}") from None


def _parse(settings: dict[str, Any], rule_ids: Collection[str]) -> Config:
    unknown = settings.keys() - {"trusted_accounts", "instance_networks", "exempt"}
    if unknown:
        raise ValueError(f"unknown setting {min(unknown)}; it can be trusted_accounts, instance_networks or exempt")
    exempt = settings.get("exempt", {})
    if not isinstance(exempt, dict):
        raise ValueError("exempt must be a table, [exempt], with one line for each rule")
    for rule_id in exempt:
        if rule_id not in rule_ids:
            raise ValueError(f"exempt: there is no rule {rule_id!r}; the rules command lists them")
    return Config(
        frozenset(_account(value) for value in _strings(settings, "trusted_accounts")),
        tuple(_network(value) for value in _strings(settings, "instance_networks")),
        {rule_id: frozenset(_principal(value) for value in _strings(exempt, rule_id)) for rule_id in exempt},
    )


def _strings(table: dict[str, Any], key: str) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f'{key} must be a list of strings in quotes, such as {key} = ["..."]')
    return value


def _account(value: str) -> str:
    if not re.fullmatch(r"\d{12}", value):
        raise ValueError(f"trusted_accounts: {value!r} is not an account id of 12 digits")
    return value


def _network(value: str) -> IPv4Network | IPv6Network:
    try:
        network = ip_network(value)
    except ValueError as error:
        raise ValueError(f"instance_networks: {error}") from None
    if is_internet(value):
        raise ValueError(f"instance_networks: {value} covers so much of the internet that it would switch the rule off")
    return network


def _principal(value: str) -> str:
    if not _PRINCIPAL.fullmatch(value):
        raise ValueError(
            f"exempt: {value!r} is not the ARN of an IAM user or role, such as arn:aws:iam::111122223333:role/deploy; "
            "for a session, name its role"
        )
    return value
