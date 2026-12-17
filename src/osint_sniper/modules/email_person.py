"""look up an email"""

from __future__ import annotations

import hashlib
import os
from typing import Any

import httpx

from ..cache import CacheLayer
from ..models import Edge, EdgeType, EntityType, Finding
from .base import BaseModule


class EmailPersonLookupModule(BaseModule):
    """discover person profiles, social accounts and PGP keys."""

    slug = "email_person"
    supported_types = [EntityType.EMAIL]

    async def probe(
        self,
        target: str,
        entity_type: EntityType,
        client: httpx.AsyncClient,
        cache: CacheLayer,
        **params: Any,
    ) -> tuple[list[Finding], list[Edge]]:
        email = target.strip().lower()
        if not email:
            return [], []

        all_findings: list[Finding] = []
        all_edges: list[Edge] = []
        discovered_usernames: list[str] = []

        try:
            gravatar_findings, gravatar_edges, user_names = await self._gravatar(
                email, client, cache
            )
            all_findings.extend(gravatar_findings)
            all_edges.extend(gravatar_edges)
            discovered_usernames.extend(user_names)
        except Exception:
            pass

        try:
            gh_findings, gh_edges, gh_usernames = await self._github_email_search(
                email, client, cache
            )
            all_findings.extend(gh_findings)
            all_edges.extend(gh_edges)
            discovered_usernames.extend(gh_usernames)
        except Exception:
            pass

        try:
            pgp_findings, pgp_edges = await self._openpgp_check(email, client, cache)
            all_findings.extend(pgp_findings)
            all_edges.extend(pgp_edges)
        except Exception:
            pass

        pdl_key = params.get("PDL_API_KEY") or os.environ.get("PDL_API_KEY")
        if pdl_key:
            try:
                pdl_findings, pdl_edges = await self._pdl_enrich(
                    email, pdl_key, client, cache
                )
                all_findings.extend(pdl_findings)
                all_edges.extend(pdl_edges)
            except Exception:
                pass

        return all_findings, all_edges

    @staticmethod
    async def _gravatar(
        email, client, cache
    ):
        """Query Gravatar API for profile data."""
        email_hash = hashlib.sha256(email.encode()).hexdigest()
        url = f"https://gravatar.com/{email_hash}.json"
        cached = cache.get("email_person_gravatar", EntityType.EMAIL, email, "profile")
        if cached is not None:
            return EmailPersonLookupModule._parse_gravatar_raw(email, cached)
        try:
            resp = await client.get(url, headers={"User-Agent": "OsintSniper/1.0"}, timeout=10.0)
            data = resp.json() if resp.status_code == 200 else None
        except Exception:
            data = None
        findings, edges, usernames = EmailPersonLookupModule._parse_gravatar_raw(email, data)
        if data is not None:
            cache.set("email_person_gravatar", EntityType.EMAIL, email, "profile", data)
        return findings, edges, usernames

    @staticmethod
    def _parse_gravatar_raw(email, data):
        """Parse raw Gravatar response into findings and edges."""
        if not isinstance(data, dict):
            return [], [], []
        profile = data.get("entry", [{}])[0] if "entry" in data else data
        if not isinstance(profile, dict):
            return [], [], []

        findings: list[Finding] = []
        edges: list[Edge] = []
        usernames: list[str] = []

        full_name = profile.get("fullName") or profile.get("name", {}).get("fullName") or profile.get("displayName")
        if full_name and isinstance(full_name, str):
            findings.append(Finding(
                source="email_person.gravatar",
                entity_type=EntityType.PERSON,
                value=full_name.strip(),
                confidence=0.85,
                metadata={"source": "gravatar", "email_verified": True},
            ))

        raw_username = profile.get("preferredUsername") or ""
        if not raw_username and isinstance(profile.get("profileUrl"), str):
            slug = profile["profileUrl"].rstrip("/").split("/")[-1].split("?")[0]
            if slug and "gravatar.com" in profile["profileUrl"].lower():
                raw_username = slug

        if isinstance(raw_username, str) and raw_username.strip():
            clean_handle = raw_username.strip()
            usernames.append(clean_handle)
            findings.append(Finding(
                source="email_person.gravatar",
                entity_type=EntityType.USERNAME,
                value=clean_handle,
                confidence=0.80,
                metadata={"source": "gravatar", "email": email, "email_verified": True},
            ))
            edges.append(Edge(
                source_entity=email,
                target_entity=clean_handle,
                entity_type_from=EntityType.EMAIL,
                entity_type_to=EntityType.USERNAME,
                relation=EdgeType.HAS_ACCOUNT,
                confidence=0.80,
                discovery_source="email_person.gravatar",
            ))

        location = profile.get("location") or profile.get("state") or profile.get("country")
        if location and isinstance(location, str):
            findings.append(Finding(
                source="email_person.gravatar",
                entity_type=EntityType.ADDRESS,
                value=location.strip(),
                confidence=0.65,
                metadata={"source": "gravatar", "field": "location"},
            ))

        bio = profile.get("aboutMe") or profile.get("bio")
        if bio and isinstance(bio, str):
            findings.append(Finding(
                source="email_person.gravatar",
                entity_type=EntityType.PERSON,
                value=bio.strip()[:255],
                confidence=0.40,
                metadata={"source": "gravatar", "field": "bio"},
            ))

        social_map = {"facebook": "fb", "twitter": "x", "x.com": "x", "linkedin": "li"}
        for url_field in ("profileUrl", "url"):
            url_val = profile.get(url_field)
            if isinstance(url_val, str):
                for domain, platform in social_map.items():
                    if domain in url_val.lower():
                        handle = url_val.split("/")[-1].split("?")[0]
                        usernames.append(handle)
                        findings.append(Finding(
                            source="email_person.gravatar",
                            entity_type=EntityType.SOCIAL_ACCOUNT,
                            value=handle.strip(),
                            confidence=0.70,
                            metadata={"source": "gravatar", "platform": platform, "linked_from": url_field},
                        ))
                        edges.append(Edge(
                            source_entity=email,
                            target_entity=handle.strip(),
                            entity_type_from=EntityType.EMAIL,
                            entity_type_to=EntityType.SOCIAL_ACCOUNT,
                            relation=EdgeType.HAS_ACCOUNT,
                            confidence=0.70,
                            discovery_source="email_person.gravatar",
                        ))
                        break

        related = profile.get("relatedUrls") or []
        if isinstance(related, list):
            for raw_url in related[:5]:
                if not isinstance(raw_url, str):
                    continue
                raw_url_str = raw_url.lower()
                for domain, platform in social_map.items():
                    if domain in raw_url_str:
                        handle = raw_url_str.split("/")[-1].split("?")[0]
                        usernames.append(handle)
                        findings.append(Finding(
                            source="email_person.gravatar",
                            entity_type=EntityType.SOCIAL_ACCOUNT,
                            value=handle.strip() or raw_url_str,
                            confidence=0.65,
                            metadata={"source": "gravatar", "platform": platform, "raw_url": raw_url},
                        ))
                        edges.append(Edge(
                            source_entity=email,
                            target_entity=handle.strip() or raw_url_str,
                            entity_type_from=EntityType.EMAIL,
                            entity_type_to=EntityType.SOCIAL_ACCOUNT,
                            relation=EdgeType.HAS_ACCOUNT,
                            confidence=0.65,
                            discovery_source="email_person.gravatar",
                        ))
        return findings, edges, usernames

    @staticmethod
    async def _github_email_search(email, client, cache):
        """Search GitHub API for accounts linked to this e-mail via public events."""
        cached = cache.get("email_person_github", EntityType.EMAIL, email, "search")
        if cached is not None:
            findings, edges, usernames = await EmailPersonLookupModule._parse_github_raw(email, client, cached)
            return findings, edges, usernames

        url = f"https://api.github.com/search/events?q=email:{email}"
        try:
            resp = await client.get(url, headers={"Accept": "application/vnd.github.v3+json", "User-Agent": "OsintSniper/1.0"}, timeout=10.0)
            data = resp.json() if resp.status_code == 200 else None
        except Exception:
            data = None

        findings, edges, usernames = await EmailPersonLookupModule._parse_github_raw(email, client, data)
        if data is not None:
            cache.set("email_person_github", EntityType.EMAIL, email, "search", data)
        return findings, edges, usernames

    @staticmethod
    async def _parse_github_raw(email, client, data):
        """Parse GitHub search/events response into findings and edges."""
        if not isinstance(data, dict) or "items" not in data:
            return [], [], []

        items = data["items"][:10] if isinstance(data["items"], list) else []
        findings: list[Finding] = []
        edges: list[Edge] = []
        usernames: list[str] = []
        seen_accounts = set()

        for item in items:
            actor_login = item.get("actor") and item["actor"].get("login") or ""
            if not actor_login or actor_login.lower() == "web":
                continue
            if actor_login in seen_accounts:
                continue
            seen_accounts.add(actor_login)

            repo_name = item.get("repo", {}).get("name", "")
            findings.append(Finding(
                source="email_person.github_events",
                entity_type=EntityType.SOCIAL_ACCOUNT,
                value=actor_login.strip(),
                confidence=0.90,
                metadata={"source": "github", "platform": "github", "repo_context": repo_name, "email_verified": True},
            ))
            usernames.append(actor_login.strip())
            edges.append(Edge(
                source_entity=email,
                target_entity=actor_login.strip(),
                entity_type_from=EntityType.EMAIL,
                entity_type_to=EntityType.SOCIAL_ACCOUNT,
                relation=EdgeType.HAS_ACCOUNT,
                confidence=0.90,
                discovery_source="email_person.github_events",
            ))

        unique_usernames = list(set(usernames))

        if unique_usernames:
            for uname in unique_usernames:
                gh_api_url = f"https://api.github.com/users/{uname}"
                try:
                    resp2 = await client.get(gh_api_url, headers={"Accept": "application/vnd.github.v3+json", "User-Agent": "OsintSniper/1.0"}, timeout=10.0)
                    if resp2.status_code == 200:
                        udata = resp2.json()
                        gh_name = udata.get("name", "")
                        gh_bio = udata.get("bio", "") or ""
                        gh_loc = udata.get("location", "") or ""
                        gh_followers = udata.get("followers", 0)
                        if gh_name:
                            findings.append(Finding(
                                source="email_person.github_profile",
                                entity_type=EntityType.PERSON,
                                value=gh_name.strip(),
                                confidence=0.85,
                                metadata={"source": "github", "username": uname},
                            ))
                        if gh_bio:
                            findings.append(Finding(
                                source="email_person.github_profile",
                                entity_type=EntityType.PERSON,
                                value=gh_bio.strip()[:255],
                                confidence=0.70,
                                metadata={"source": "github", "username": uname, "field": "bio"},
                            ))
                        if gh_loc:
                            findings.append(Finding(
                                source="email_person.github_profile",
                                entity_type=EntityType.ADDRESS,
                                value=gh_loc.strip(),
                                confidence=0.65,
                                metadata={"source": "github", "username": uname, "field": "location"},
                            ))
                        if gh_followers:
                            findings.append(Finding(
                                source="email_person.github_profile",
                                entity_type=EntityType.METRIC,
                                value=f"{gh_followers} followers on GitHub",
                                confidence=0.50,
                                metadata={"source": "github", "username": uname, "metric": "followers"},
                            ))
                        gh_company = udata.get("company", "") or ""
                        if gh_company:
                            findings.append(Finding(
                                source="email_person.github_profile",
                                entity_type=EntityType.ORGANIZATION,
                                value=gh_company.strip(),
                                confidence=0.60,
                                metadata={"source": "github", "username": uname, "field": "company"},
                            ))
                            edges.append(Edge(
                                source_entity=uname,
                                target_entity=gh_company.strip(),
                                entity_type_from=EntityType.SOCIAL_ACCOUNT,
                                entity_type_to=EntityType.ORGANIZATION,
                                relation=EdgeType.WORKS_AT,
                                confidence=0.60,
                                discovery_source="email_person.github_profile",
                            ))
                        for social in ("twitter_username", "blog"):
                            handle = udata.get(social) or ""
                            if not handle:
                                continue
                            platform_map = {"twitter_username": "x", "blog": "personal_site"}
                            plat = platform_map.get(social, social)
                            is_url = "http" in handle.lower()
                            val = handle.split("/")[-1].split("?")[0] if not is_url else handle
                            findings.append(Finding(
                                source="email_person.github_profile",
                                entity_type=EntityType.SOCIAL_ACCOUNT,
                                value=val.strip(),
                                confidence=0.70,
                                metadata={"source": "github", "username": uname, "platform": plat},
                            ))
                            usernames.append(val.strip())
                except Exception:
                    pass

        return findings, edges, unique_usernames

    @staticmethod
    async def _openpgp_check(email, client, cache):
        """Look up OpenPGP public key on standard keyserver(s)."""
        cached = cache.get("email_person_openpgp", EntityType.EMAIL, email, "lookup")
        if cached is not None:
            return EmailPersonLookupModule._parse_openpgp_raw(email, cached)

        servers = [
            "https://keyserver.ubuntu.com",
            "hkps://keys.openpgp.org",
            "hkps://keyserver.pgp.com",
        ]
        results = None
        for srv in servers:
            try:
                keyserver_url = f"{srv}/pks/lookup?op=get&search=0x{email}"
                resp = await client.get(keyserver_url, timeout=15.0)
                if resp.status_code == 200 and resp.text.strip():
                    results = resp.text
                    break
            except Exception:
                continue

        findings, edges = EmailPersonLookupModule._parse_openpgp_raw(email, results)
        if results is not None:
            cache.set("email_person_openpgp", EntityType.EMAIL, email, "lookup", results)
        return findings, edges

    @staticmethod
    def _parse_openpgp_raw(email, raw):
        """Parse OpenPGP keyserver response (RFC 4880 fingerprint block)."""
        if not raw or not isinstance(raw, str):
            return [], []

        findings: list[Finding] = []
        edges: list[Edge] = []

        uid_line = None
        lines = raw.splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("# ") or not stripped:
                continue
            if stripped.startswith("uid:"):
                parts = stripped.split("] ", 1) if "] " in stripped else stripped.split(":", 2)
                if len(parts) > 1:
                    uid_name = parts[1].strip().split("<")[0].strip()
                    uid_line = uid_name or None
                break

        if not uid_line:
            for line in lines:
                stripped = line.strip()
                if stripped and not stripped.startswith("# ") and "]" in stripped and "<" in stripped:
                    uid_line = stripped.split("<")[0].split("] ", 1)[-1].strip()
                    break

        if uid_line:
            findings.append(Finding(
                source="email_person.openpgp",
                entity_type=EntityType.PERSON,
                value=uid_line.strip(),
                confidence=0.75,
                metadata={"source": "openpgp", "fingerprint": raw.split("\n")[0] if raw else "", "email_verified": True},
            ))
            edges.append(Edge(
                source_entity=email,
                target_entity=uid_line.strip(),
                entity_type_from=EntityType.EMAIL,
                entity_type_to=EntityType.PERSON,
                relation=EdgeType.BELONGS_TO,
                confidence=0.75,
                discovery_source="email_person.openpgp",
            ))

        fp_line = ""
        for line in lines:
            stripped = line.strip()
            if "pub" in stripped or "fpr" in stripped:
                parts = stripped.split(" ")
                if len(parts) >= 2 and len(parts[-1]) >= 40:
                    fp_line = parts[-1]
                    break

        if fp_line:
            findings.append(Finding(
                source="email_person.openpgp",
                entity_type=EntityType.CRYPTOCURRENCY,
                value=fp_line.strip()[:64],
                confidence=0.70,
                metadata={"source": "openpgp", "type": "fingerprint"},
            ))

        return findings, edges

    @staticmethod
    async def _pdl_enrich(email, pdl_key, client, cache):
        """Enrich email with PDL (PDL.io) social profiles and biometric data."""
        cached = cache.get("email_person_pdl", EntityType.EMAIL, email, "enrich")
        if cached is not None:
            return EmailPersonLookupModule._parse_pdl_raw(email, cached)

        url = f"https://api.pdl.io/v1/lookup?email={email}"
        headers = {"Authorization": f"Bearer {pdl_key}", "Accept": "application/json"}
        try:
            resp = await client.get(url, headers=headers, timeout=15.0)
            data = resp.json() if resp.status_code == 200 else None
        except Exception:
            data = None

        findings, edges = EmailPersonLookupModule._parse_pdl_raw(email, data)
        if data is not None:
            cache.set("email_person_pdl", EntityType.EMAIL, email, "enrich", data)
        return findings, edges

    @staticmethod
    def _parse_pdl_raw(email, data):
        """Parse PDL.io lookup response into findings and edges."""
        if not isinstance(data, dict):
            return [], []

        findings: list[Finding] = []
        edges: list[Edge] = []

        profiles = data.get("profiles", {}) or data.get("social_profiles", {})
        if isinstance(profiles, dict) and "profiles" not in profiles:
            for platform, profile_data in profiles.items():
                if not isinstance(profile_data, dict):
                    continue
                profile_url = profile_data.get("url") or ""
                username = profile_data.get("username") or profile_data.get("name", "")

                if username:
                    findings.append(Finding(
                        source="email_person.pdl",
                        entity_type=EntityType.SOCIAL_ACCOUNT,
                        value=username.strip(),
                        confidence=0.75,
                        metadata={"source": "pdl", "platform": platform, "url": profile_url},
                    ))
                    edges.append(Edge(
                        source_entity=email,
                        target_entity=username.strip(),
                        entity_type_from=EntityType.EMAIL,
                        entity_type_to=EntityType.SOCIAL_ACCOUNT,
                        relation=EdgeType.HAS_ACCOUNT,
                        confidence=0.75,
                        discovery_source="email_person.pdl",
                    ))

        name = ""
        if isinstance(data.get("name"), str):
            name = data.get("name") or ""
        else:
            name = data.get("fullName", "") or data.get("full_name", "")
        if name.strip():
            findings.append(Finding(
                source="email_person.pdl",
                entity_type=EntityType.PERSON,
                value=name.strip(),
                confidence=0.80,
                metadata={"source": "pdl", "email_verified": True},
            ))

        location = data.get("location") or data.get("city") or data.get("state") or ""
        if isinstance(location, str) and location.strip():
            findings.append(Finding(
                source="email_person.pdl",
                entity_type=EntityType.ADDRESS,
                value=location.strip(),
                confidence=0.60,
                metadata={"source": "pdl", "field": "location"},
            ))

        bio = data.get("bio") or data.get("description") or ""
        if isinstance(bio, str) and bio.strip():
            findings.append(Finding(
                source="email_person.pdl",
                entity_type=EntityType.PERSON,
                value=bio.strip()[:255],
                confidence=0.45,
                metadata={"source": "pdl", "field": "bio"},
            ))

        image_url = data.get("image") or data.get("avatar") or ""
        if isinstance(image_url, str) and image_url.strip() and image_url.startswith(("http://", "https://")):
            findings.append(Finding(
                source="email_person.pdl",
                entity_type=EntityType.IMAGE,
                value=image_url.strip(),
                confidence=0.55,
                metadata={"source": "pdl", "type": "avatar"},
            ))

        return findings, edges