from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Config:
    exempt: Mapping[str, frozenset[str]] = field(default_factory=dict)
