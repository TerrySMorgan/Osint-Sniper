"""AbuseIPDB lookup — blacklist status for IPs""

from __future__ import annotations

from typing import Any

import httpx

from ..cache import CacheLayer
from ..models import Edge, EntityType, Finding
from .base import BaseModule


class AbuseipdbModule(BaseModule):
    slug = "abuseipdb"
    supported_types = [EntityType.IP]

    def _clamp_confidence(self, raw_score: int) -> float:
        """Clamp abuseConfidenceScore (0–100) to 0.8 max."""
        return min(0.8, raw_score / 100)

    def _build_findings(
        self, target: str, entity_type: EntityType, data: dict[str, Any], *, from_cache: bool = False
    ) -> list[Finding]:
        report = data.get("data")
        if not isinstance(report, dict):
            return []

        raw_score = report.get("abuseConfidenceScore")
        if raw_score is None:
            if not from_cache:
                return []
            confidence = 0.8
        else:
            confidence = self._clamp_confidence(raw_score)
            if confidence <= 0:
                return []

        return [
            Finding(
                source=self.slug,
                entity_type=entity_type,
                value=target,
                confidence=confidence,
                metadata={"public_ip": bool(report.get("isPublic"))},
            )
        ]

    async def probe(
        self, target: str, entity_type: EntityType, client: httpx.AsyncClient, cache: CacheLayer, **params: Any
    ) -> tuple[list[Finding], list[Edge]]:
        cached = cache.get(self.slug, entity_type, target, "default")
        if cached is not None:
            return self._build_findings(target, entity_type, cached, from_cache=True), []

        api_key = params.get("abuseipdb_api_key") or getattr(self, "api_key", None)
        if not api_key:
            return [], []

        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": api_key, "Accept": "application/json"}
        query = {"ipAddress": target}

        resp = await self._hit(client, "GET", url, headers=headers, params=query)
        if not resp.content:
            return [], []

        try:
            data = resp.json()
        except ValueError:
            return [], []

        if not isinstance(data, dict) or not data.get("data"):
            return [], []

        findings = self._build_findings(target, entity_type, data, from_cache=False)
        cache.set(self.slug, entity_type, target, "default", data)
        return findings, []


# Alias for test imports that expect the PascalCase name.
AbuseIPDBModule = AbuseipdbModule