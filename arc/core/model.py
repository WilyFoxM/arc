"""Core evidence records. Identity and interpretation are source-scoped, not verified by these types."""
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union


@dataclass(frozen=True)
class Snapshot:
    source: str
    path: Optional[Union[str, Path]]
    version: str = ''
    options: Mapping[str, Any] = field(default_factory=dict)
    limitations: Sequence[str] = field(default_factory=tuple)
    status: str = 'import_completed'
    input_sha256: Optional[str] = None


@dataclass(frozen=True)
class Entity:
    id: str
    name: str
    kind: str = 'function'
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Observation:
    snapshot_id: str
    entity_id: Optional[str]
    kind: str
    data: Any
    location: Optional[str] = None


@dataclass(frozen=True)
class Relation:
    snapshot_id: str
    source_id: str
    target_id: str
    kind: str
    data: Mapping[str, Any] = field(default_factory=dict)
    location: Optional[str] = None


@dataclass(frozen=True)
class Claim:
    id: str
    entity_id: str
    observation_id: int
    property: str
    location_space: str
    location: str
    binary_sha256: str
    value: Any
    basis: Mapping[str, Any]
    rule: str
