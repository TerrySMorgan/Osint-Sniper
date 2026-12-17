"""Abstract base class for all OSINT probe modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import httpx
from httpx import AsyncClient, Response

from ..cache import CacheLayer
from ..models import Edge, EntityType, Finding


class BaseModule(ABC):
    """All probe plugins inherit from this base class."""

    # -- required overrides -------------------------------------------------

    @property
    @abstractmethod
    def slug(self) -> str:
        """Unique module identifier, e.g. ``ipinfo``, ``vulners_rir``."""
        ...

    @property
    @abstractmethod
    def supported_types(self) -> list[EntityType]:
        """Which entity types this module can probe."""
        ...

    # -- optional hooks (no-op by default) ---------------------------------

    async def before_request(
        self, client: AsyncClient, params: dict[str, Any]
    ) -> dict[str, Any]:  # noqa: ARG002
        """Pre-flight hook — override to add headers, rate-sleep, etc."""
        return params

    @abstractmethod
    async def probe(
        self,
        target: str,
        entity_type: EntityType,
        client: AsyncClient,
        cache: CacheLayer,
        **params: Any,
    ) -> tuple[list[Finding], list[Edge]]:
        """Run the module's primary lookup against *target* and return findings + edges."""
        ...

    # -- convenience -------------------------------------------------------

    def _cached_or_miss(
        self,
        cache: CacheLayer,
        entity_type: EntityType,
        value: str,
        result_key: str = "default",
        **params: Any,
    ) -> dict | None:  # noqa: A002
        """Check cache layer; returns stored dict or None on miss."""
        return cache.get(self.slug, entity_type, value, result_key)

    async def _hit(
        self,
        client: AsyncClient,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> Response:
        """Perform a single request with standard error handling."""
        resp = await client.request(method, url, headers=headers, **kwargs)
        resp.raise_for_status()
        return resp

    @staticmethod
    async def _sleep(seconds: float) -> None:
        import asyncio  # lazy import — used only inside subclasses
        await asyncio.sleep(seconds)
