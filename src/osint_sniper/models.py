"""Standardised Finding and Edge dataclasses."""

from __future__ import annotations

import json
import dataclasses
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class EntityType(str, Enum):
    """ recognised target entity types — strict priority order. """
    IP = "ip"
    EMAIL = "email"
    DOMAIN = "domain"
    USERNAME = "username"
    PERSON = "person"       # full name / display name discoveries
    PHONE = "phone"         # phone-number findings
    ADDRESS = "address"     # address/location findings
    SOCIAL_ACCOUNT = "social_account"  # social-platform account handle


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

@dataclasses.dataclass(kw_only=True, slots=True)
class Finding:
    """A single discovery produced by a module."""

    source: str                       # module slug
    entity_type: EntityType           # validated enum
    value: str                        # discovered raw value
    confidence: float = 0.5           # 0.0 — 1.0
    timestamp: datetime = dataclasses.field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.confidence, (int, float)):
            raise TypeError("confidence must be a number")
        self.confidence = max(0.0, min(1.0, float(self.confidence)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "entity_type": self.entity_type.value,
            "value": self.value,
            "confidence": self.confidence,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)


# ---------------------------------------------------------------------------
# Edge
# ---------------------------------------------------------------------------

@dataclasses.dataclass(kw_only=True, slots=True)
class Edge:
    """A relationship between two discovered entities."""

    source_entity: str
    target_entity: str
    relation: str
    discovery_source: str
    timestamp: datetime = dataclasses.field(default_factory=lambda: datetime.now(timezone.utc))
    entity_type_from: EntityType | None = None
    entity_type_to: EntityType | None = None
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_entity": self.source_entity,
            "target_entity": self.target_entity,
            "relation": self.relation,
            "discovery_source": self.discovery_source,
            "timestamp": self.timestamp.isoformat(),
            "entity_type_from": self.entity_type_from.value if self.entity_type_from else None,
            "entity_type_to": self.entity_type_to.value if self.entity_type_to else None,
            "confidence": self.confidence,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)


# ---------------------------------------------------------------------------
# Edge Type Constants — human-readable relation labels
# ---------------------------------------------------------------------------

class EdgeType:
    """Standardised edge/relation type constants."""
    HAS_PHONE = "has_phone"
    LIVES_AT = "lives_at"
    OWNS_EMAIL = "owns_email"
    HAS_ACCOUNT = "has_account"
    WORKS_AT = "works_at"
    BELONGS_TO = "belongs_to"
    ASSOCIATED_WITH = "associated_with"

    @staticmethod
    def values() -> list[str]:
        return [
            EdgeType.HAS_PHONE,
            EdgeType.LIVES_AT,
            EdgeType.OWNS_EMAIL,
            EdgeType.HAS_ACCOUNT,
            EdgeType.WORKS_AT,
            EdgeType.BELONGS_TO,
            EdgeType.ASSOCIATED_WITH,
        ]


# ---------------------------------------------------------------------------
# ResultsCollector — engine output accumulator
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class ResultsCollector:
    """Collects findings, edges and errors from concurrent module execution."""
    findings: list[Finding] = dataclasses.field(default_factory=list)
    edges: list[Edge] = dataclasses.field(default_factory=list)
    errors: list[str] = dataclasses.field(default_factory=list)
