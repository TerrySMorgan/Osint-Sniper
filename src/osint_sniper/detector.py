"""Auto-detect input target type: ip, email, domain, or username."""

from __future__ import annotations

import re
from osint_sniper.models import EntityType


# Pre-compile once at import time — deterministic, no network calls.
_RE_IP = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)$"
)

_RE_EMAIL = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+\/=?^_`{|}~-]+@[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9\-])*"
    r"\.[a-zA-Z]{2,}$"
)

_RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}$"
)


def detect_target_type(target: str) -> EntityType:
    """Classify *target* in strict priority order: ip → email → domain → username.

    Raises
    ------
    ValueError
        If *target* is empty or whitespace only.
    """
    stripped = target.strip()
    if not stripped:
        raise ValueError("Target string must not be empty")

    # 1. IP (highest priority)
    if _RE_IP.match(stripped):
        return EntityType.IP

    # 2. Email
    if _RE_EMAIL.match(stripped):
        return EntityType.EMAIL

    # 3. Domain name
    if _RE_DOMAIN.match(stripped):
        return EntityType.DOMAIN

    # 4. Username (fallback)
    return EntityType.USERNAME


__all__ = ["detect_target_type"]
