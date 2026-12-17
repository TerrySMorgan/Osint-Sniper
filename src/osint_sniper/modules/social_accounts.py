"""checks socials across major platforms"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from ..cache import CacheLayer
from ..models import Edge, EdgeType, EntityType, Finding
from .base import BaseModule


class SocialAccountsModule(BaseModule):
    slug = "social_accounts"
    supported_types = [EntityType.USERNAME]

    _ENDPOINTS = [
        {"platform": "reddit", "url_template": "https://www.reddit.com/user/{target}/about.json"},
        {"platform": "keybase", "url_template": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={target}"},
        {"platform": "hackernews", "url_template": "https://hacker-news.firebaseio.com/v0/user/{target}.json"},
        {"platform": "gitlab", "url_template": "https://gitlab.com/api/v4/users?username={target}"},
        {"platform": "devto", "url_template": "https://dev.to/api/users/by_username?url={target}"},
    ]

    async def probe(
        self,
        target: str,
        entity_type: EntityType,
        client: httpx.AsyncClient,
        cache: CacheLayer,
        **params: Any,
    ) -> tuple[list[Finding], list[Edge]]:
        clean_target = target.strip()
        if entity_type is not EntityType.USERNAME or not clean_target:
            return [], []

        all_findings: list[Finding] = []
        all_edges: list[Edge] = []

        results = await asyncio.gather(
            *(
                self._check_endpoint(
                    clean_target,
                    ep["url_template"].format(target=clean_target),
                    ep["platform"],
                    client,
                    cache,
                )
                for ep in self._ENDPOINTS
            ),
            return_exceptions=True,
        )

        for result in results:
            if isinstance(result, Exception) or result is None:
                continue
            findings, edges = result
            all_findings.extend(findings)
            all_edges.extend(edges)

        return all_findings, all_edges

    async def _check_endpoint(
        self,
        target: str,
        url: str,
        platform: str,
        client: httpx.AsyncClient,
        cache: CacheLayer,
    ) -> tuple[list[Finding], list[Edge]] | None:
        cached = cache.get(self.slug, EntityType.USERNAME, url, "result")
        if cached is not None and isinstance(cached, dict):
            if cached.get("exists"):
                return self._parse_response(target, url, platform, cached)
            return None

        try:
            resp = await client.get(
                url,
                headers={"User-Agent": "OsintSniper/1.0"},
                timeout=5.0,
            )
        except Exception:
            return None

        if resp.status_code != 200:
            return None

        try:
            data = resp.json()
        except Exception:
            return None

        exists, display_name, bio = self._determine_exists(platform, data)
        if not exists:
            cache.set(self.slug, EntityType.USERNAME, url, "result", {"exists": False})
            return None

        result = {"exists": True, "display_name": display_name, "bio": bio}
        cache.set(self.slug, EntityType.USERNAME, url, "result", result)
        return self._parse_response(target, url, platform, result)

    @staticmethod
    def _determine_exists(platform: str, data: Any) -> tuple[bool, str, str]:
        if platform == "reddit":
            d = data if isinstance(data, dict) else {}
            name = ((d.get("data") or {}).get("name") or "").strip()
            return bool(name), name, ""

        if platform == "keybase":
            users = data.get("the_users") if isinstance(data, dict) else []
            first = _first(users) if users else None
            if isinstance(first, dict):
                profile = first.get("profile") or {}
                uname = (profile.get("username") or "").strip()
                full_name = (profile.get("full_name") or "").strip()
                bio = (profile.get("bio") or "").strip()
                return bool(uname or full_name), full_name or uname, bio
            return False, "", ""

        if platform == "hackernews":
            d = data if isinstance(data, dict) else {}
            uname = (d.get("id") or "").strip()
            karma = str(d.get("karma", "")) if d.get("karma") is not None else ""
            return bool(uname), uname, karma

        if platform == "gitlab":
            first = _first(data) if isinstance(data, list) else None
            if isinstance(first, dict):
                name = ((first.get("name") or first.get("username")) or "").strip()
                bio = (first.get("bio") or "").strip()
                return bool(name), name, bio
            return False, "", ""

        if platform == "devto":
            d = data if isinstance(data, dict) else {}
            name = ((d.get("name") or d.get("username")) or "").strip()
            bio = (d.get("bio") or "").strip()
            return bool(name), name, bio

        return False, "", ""

    @staticmethod
    def _parse_response(
        target: str,
        endpoint_url: str,
        platform: str,
        result: dict[str, Any],
    ) -> tuple[list[Finding], list[Edge]]:
        findings: list[Finding] = []
        edges: list[Edge] = []

        display_name = (result.get("display_name") or "").strip()
        bio = (result.get("bio") or "").strip()
        account_ref = f"{platform}:{target}"

        findings.append(
            Finding(
                source=SocialAccountsModule.slug,
                entity_type=EntityType.SOCIAL_ACCOUNT,
                value=account_ref,
                confidence=0.75,
                metadata={
                    "source": platform,
                    "username": target,
                    "display_name": display_name or target,
                    "bio": bio[:255] if bio else "",
                    "endpoint": endpoint_url,
                },
            )
        )
        edges.append(
            Edge(
                source_entity=target,
                target_entity=account_ref,
                relation=EdgeType.HAS_ACCOUNT,
                entity_type_from=EntityType.USERNAME,
                entity_type_to=EntityType.SOCIAL_ACCOUNT,
                confidence=0.75,
                discovery_source=f"{SocialAccountsModule.slug}.{platform}",
            )
        )
        if display_name:
            findings.append(
                Finding(
                    source=SocialAccountsModule.slug,
                    entity_type=EntityType.PERSON,
                    value=display_name,
                    confidence=0.50,
                    metadata={
                        "source": platform,
                        "username": target,
                        "field": "display_name",
                    },
                )
            )
        return findings, edges


def _first(seq: Any) -> Any:
    try:
        return next(iter(seq)) if seq else None
    except (TypeError, StopIteration):
        return None