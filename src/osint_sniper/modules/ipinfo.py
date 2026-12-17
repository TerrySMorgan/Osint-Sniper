"""ipinfo.io — IP geolocation / org lookup"""

from __future__ import annotations

import inspect
from typing import Any

import httpx

from ..cache import CacheLayer
from ..models import Edge, EntityType, Finding
from .base import BaseModule


class IpinfoModule(BaseModule):
    slug = "ipinfo"
    supported_types = [EntityType.IP]

    async def probe(
        self, target: str, entity_type: EntityType, client: httpx.AsyncClient, cache: CacheLayer, **params: Any
    ) -> tuple[list[Finding], list[Edge]]:
        cached = self._cached_or_miss(cache, entity_type, target)
        if cached:
            return [Finding(source=self.slug, entity_type=EntityType.IP, value=cached.get("ip") or target, confidence=0.9)], []

        resp = await self._hit(client, "GET", f"https://ipinfo.io/{target}/json")
        raw_data = resp.json()
        data: dict[str, Any] = await raw_data if inspect.isawaitable(raw_data) else raw_data

        company_obj = data.get("company")
        company_name = company_obj.get("name") if isinstance(company_obj, dict) and company_obj.get("name") else f"{target}-admin"

        findings: list[Finding] = [
            Finding(source=self.slug, entity_type=EntityType.IP, value=target, confidence=0.95),
            Finding(
                source=self.slug,
                entity_type=EntityType.EMAIL,
                value=company_name,
                confidence=0.3,
                metadata={"context": "company-name-as-email"},
            ),
        ]

        edges = [
            Edge(
                source_entity=target,
                target_entity=f"[{data.get('loc', 'unknown')}] {data.get('city', '')}".strip(),
                relation="located_in",
                discovery_source=self.slug,
            )
        ]

        cache.set(self.slug, entity_type, target, "default", data)
        return findings, edges