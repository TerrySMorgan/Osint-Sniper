"""GitHub user search"""

from __future__ import annotations

import inspect
from typing import Any

import httpx

from ..cache import CacheLayer
from ..models import Edge, EdgeType, EntityType, Finding
from .base import BaseModule


class GithubUserModule(BaseModule):
    slug = "github_user"
    supported_types = [EntityType.USERNAME]

    async def probe(
        self, target: str, entity_type: EntityType, client: httpx.AsyncClient, cache: CacheLayer, **params: Any
    ) -> tuple[list[Finding], list[Edge]]:
        cached = self._cached_or_miss(cache, entity_type, target)
        if cached:
            return [Finding(source=self.slug, entity_type=EntityType.USERNAME, value=cached.get("login", target), confidence=0.95)], []

        headers = {"Accept": "application/vnd.github+json", "User-Agent": "OsintSniper/1.0"}
        token = params.get("github_token")
        if token:
            headers["Authorization"] = f"token {token}"

        resp = await self._hit(client, "GET", f"https://api.github.com/users/{target}", headers=headers)
        raw_data = resp.json()
        data = await raw_data if inspect.isawaitable(raw_data) else raw_data

        email_value = data.get("email") or ""
        login_value = data.get("login") or target
        findings: list[Finding] = [
            Finding(source=self.slug, entity_type=EntityType.USERNAME, value=login_value, confidence=0.95),
        ]
        edges: list[Edge] = []

        if email_value:
            findings.append(Finding(source=self.slug, entity_type=EntityType.EMAIL, value=email_value, confidence=0.8))
            edges.append(Edge(
                source_entity=login_value, target_entity=email_value,
                relation=EdgeType.OWNS_EMAIL,
                entity_type_from=EntityType.USERNAME, entity_type_to=EntityType.EMAIL,
                confidence=0.8, discovery_source=self.slug,
            ))

        repo_count = data.get("public_repos", 0)
        if repo_count:
            findings.append(Finding(
                source=self.slug, entity_type=EntityType.USERNAME, value=f"repo:{login_value}", confidence=0.4,
                metadata={"public_repos": repo_count},
            ))

        cache.set(self.slug, entity_type, target, "default", data)
        return findings, edges