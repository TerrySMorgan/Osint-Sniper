"""Async engine, fan-out to modules with rate limits and timeouts."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, TYPE_CHECKING

import httpx
from rich.console import Console

from .cache import CacheLayer
from .models import Edge, EntityType, Finding, ResultsCollector

try:
    from . import __version__
except ImportError:  # pragma: no cover — installed in editable mode
    __version__ = "dev"

if TYPE_CHECKING:
    from .modules.base import BaseModule  # noqa: F401


_DEFAULT_TIMEOUT = 10.0
_MAX_CONCURRENCY = 8
_ENC_PREFIX = "ENC:"


def _decrypt_env_value(val: str, env_dir: Path | None = None) -> str:
    """Decrypt an ENC:-prefixed value loaded from .env."""
    if not val or not val.startswith(_ENC_PREFIX):
        return val
    body = val[len(_ENC_PREFIX):]
    if body.startswith("FERNET:"):
        token = body[len("FERNET:"):].encode("ascii")
        try:
            from cryptography.fernet import Fernet

            base = env_dir or (
                Path(sys.executable).resolve().parent
                if getattr(sys, "frozen", False)
                else Path.cwd()
            )
            key_path = base / ".osintsniper.key"
            if key_path.exists():
                key = key_path.read_bytes().strip()
                return Fernet(key).decrypt(token).decode("utf-8")
        except Exception:
            return ""
    elif body.startswith("XOR:"):
        encoded = body[len("XOR:"):]
        try:
            seed = f"{os.environ.get('COMPUTERNAME', '')}:{os.environ.get('USERNAME', '')}:osintsniper".encode("utf-8")
            digest = hashlib.sha256(seed).digest()
            raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
            return bytes(b ^ digest[i % len(digest)] for i, b in enumerate(raw)).decode("utf-8")
        except Exception:
            return ""
    return val


def _load_dotenv_files(override: bool = True) -> None:
    """Load and decrypt .env from current working directory and the executable/project directory."""
    candidates: list[Path] = [Path.cwd() / ".env"]
    if getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / ".env")
    else:
        candidates.append(Path(__file__).resolve().parents[2] / ".env")

    seen: set[Path] = set()
    for env_path in candidates:
        resolved = env_path.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        for raw_line in resolved.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if val.startswith(_ENC_PREFIX):
                val = _decrypt_env_value(val, resolved.parent)
            if key and (override or key not in os.environ):
                os.environ[key] = val


class ModuleRegistry:
    """Manages the collection of registered probe modules."""

    _registered: dict[str, type["BaseModule"]] = {}

    @classmethod
    def register(cls, module_cls: type["BaseModule"]) -> None:
        if hasattr(module_cls, "slug"):
            cls._registered[module_cls.slug] = module_cls

    @staticmethod
    def can_handle_module(
        module_cls: type["BaseModule"], supported_types: list[EntityType]
    ) -> bool:
        mod_types = getattr(module_cls, "supported_types", [])
        mod_values = {getattr(mt, "value", mt) for mt in mod_types}
        return all(getattr(t, "value", t) in mod_values for t in supported_types)

    def _default_modules(self) -> list[Any]:
        from .modules.ipinfo import IpinfoModule  # noqa: F811
        from .modules.virus_total import VirusTotalModule  # noqa: F811
        from .modules.email_person import EmailPersonLookupModule  # noqa: F811
        from .modules.github_user import GithubUserModule  # noqa: F811
        from .modules.social_accounts import SocialAccountsModule  # noqa: F811
        return [
            IpinfoModule(),
            VirusTotalModule(),
            EmailPersonLookupModule(),
            GithubUserModule(),
            SocialAccountsModule(),
        ]

    def load(self, env_prefix: str = "") -> list[Any]:
        _load_dotenv_files(override=True)
        modules = self._default_modules()
        seen_slugs = {getattr(m, "slug", None) for m in modules}

        for slug, mod_cls in self._registered.items():
            if slug not in seen_slugs:
                modules.append(mod_cls())
                seen_slugs.add(slug)

        vt_key = (
            os.environ.get("VIRUSTOTAL_API_KEY")
            or os.environ.get("VT_API_KEY")
            or (os.environ.get(f"{env_prefix}_API_KEY") if env_prefix else None)
        )
        for mod in modules:
            if hasattr(mod, "slug") and mod.slug == "virus_total" and vt_key:
                mod.api_key = vt_key  # type: ignore[attr-defined]
        return modules


def _flatten_items(items: Any) -> list[Any]:
    out: list[Any] = []
    if not items:
        return out
    for item in items:
        if isinstance(item, (list, tuple)):
            out.extend(_flatten_items(item))
        elif item is not None:
            out.append(item)
    return out


def _fmt_results(collector: ResultsCollector, fmt: str) -> str:
    findings = _flatten_items(collector.findings)
    edges = _flatten_items(collector.edges)

    if fmt == "json":
        return json.dumps({
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in findings],
            "edges": [e.to_dict() if hasattr(e, "to_dict") else e for e in edges],
            "errors": collector.errors,
        }, indent=2, default=str)

    lines: list[str] = []
    lines.append("")
    lines.append(f"Findings  : {len(findings)}")
    lines.append(f"Edges     : {len(edges)}")
    lines.append(f"Errors    : {len(collector.errors)}")
    lines.append("")

    if findings:
        lines.append("[bold]=== FINDINGS ===[/]")
        for f in findings:
            confidence = int(f.confidence * 100)
            extra = ""
            if f.entity_type is EntityType.SOCIAL_ACCOUNT:
                plat = f.metadata.get("source", "unknown") or "unknown"
                edge_t = f.metadata.get("edge_type", "") or f.metadata.get("platform", "")
                dn = f.metadata.get("display_name", "")
                parts = [f"[cyan]{f.source}[/]"]
                if plat and plat != f.source:
                    parts.append(f"platform:[cyan]{plat}[/]")
                if edge_t:
                    parts.append(f"type:[cyan]{edge_t}[/]")
                if dn and dn != f.value:
                    extra = f'  — "{dn}"'
                extra = f"  ({', '.join(parts)}){extra}"
            elif f.entity_type is EntityType.PERSON:
                field = f.metadata.get("field", "")
                if field:
                    extra = f"  [dim](field: {field})[/]"

            lines.append(
                f"  [{f.entity_type.value:>12}] "
                f"[green]{confidence}%[/]  {f.value}  "
                f"(from [cyan]{f.source}[/]){extra}"
            )
        lines.append("")

    if edges:
        lines.append("[bold]=== EDGES ===[/]")
        for e in edges:
            lines.append(
                f"  [{e.discovery_source:>14}] {e.relation}  "
                f"[cyan]{e.source_entity}[/] → [magenta]{e.target_entity}[/]"
            )
        lines.append("")

    if collector.errors:
        lines.append("[bold][red]=== ERRORS ===[/][/]")
        for err in collector.errors:
            lines.append(f"  {err}")
        lines.append("")

    return "\n".join(lines)


class ScanEngine:
    """Orchestrates concurrent module probes."""

    def __init__(
        self,
        target: str,
        cache_dir: str | Path = ".cache",
        max_concurrency: int = _MAX_CONCURRENCY,
        timeout: float = _DEFAULT_TIMEOUT,
        rate_limit_delay: float = 0.5,
    ) -> None:
        self._target = target
        self._cache_dir = Path(cache_dir)
        self._max_concurrency = max_concurrency
        self._timeout = timeout
        self._rate_limit_delay = rate_limit_delay
        self._cache: CacheLayer | None = None
        self._client: httpx.AsyncClient | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._modules: list[Any] = []
        self._pivoted_keys: set[tuple[str, str]] = set()

    @staticmethod
    def _strip_prefix(value: str) -> str:
        """Remove known prefixes from target strings."""
        if not value:
            return ""
        for prefix in ("repo:", "platform:"):
            if value.lower().startswith(prefix):
                stripped = value[len(prefix):].strip()
                return stripped if stripped else ""
        return value

    async def start(self) -> None:
        _load_dotenv_files(override=True)
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        db_path = str(self._cache_dir / "osintsniper.db")
        self._cache = CacheLayer(db_path=db_path)
        self._client = httpx.AsyncClient(timeout=self._timeout)
        self._semaphore = asyncio.Semaphore(max(self._max_concurrency, 1))
        registry = ModuleRegistry()
        self._modules = registry.load(env_prefix="VT")

    async def stop(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def modules(self) -> list[Any]:
        return self._modules

    async def run(self, target: str, entity_type: EntityType) -> ResultsCollector:
        _load_dotenv_files(override=True)
        collector = ResultsCollector()
        target_val = getattr(entity_type, "value", entity_type)
        applicable_modules = [
            m for m in self._modules
            if any(getattr(t, "value", t) == target_val for t in getattr(m, "supported_types", []))
        ]

        tasks = [
            self._run_module(module, target, entity_type, collector)
            for module in applicable_modules
        ]
        await asyncio.gather(*tasks)

        pivot_findings, pivot_edges = await self._pivot_username_edges(
            collector, client=self._client
        )
        collector.findings = _flatten_items(collector.findings) + _flatten_items(pivot_findings)
        collector.edges = _flatten_items(collector.edges) + _flatten_items(pivot_edges)

        self._persist(collector)
        return collector

    async def _run_module(
        self,
        module: Any,
        target: str,
        entity_type: EntityType,
        collector: ResultsCollector,
    ) -> None:
        async with self._semaphore or asyncio.Semaphore(1):  # type: ignore[union-attr]
            console = Console(force_terminal=True)

            try:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    await asyncio.wait_for(
                        self._probe(module, target, entity_type, client, collector),
                        timeout=self._timeout,
                    )
                console.print(f"  [bold green][+][/bold green] {module.slug}")
            except (asyncio.TimeoutError, TimeoutError):
                error_msg = f"[red]\\[timeout]{module.slug} — timeout after {self._timeout}s"
                collector.errors.append(error_msg)
                console.print(f"  [red]\\[timeout]{module.slug}")
            except httpx.HTTPStatusError as exc:
                error_msg = f"[red]\\[HTTP {exc.response.status_code}]{module.slug}"
                collector.errors.append(error_msg)
                console.print(f"  [red]\\[HTTP {exc.response.status_code}]{module.slug}")
            except Exception as exc:
                error_msg = f"[red]\\[error]{module.slug}: {exc}"
                collector.errors.append(error_msg)
                console.print(f"  [red]\\[error]{module.slug}: {exc}")

    async def _probe(
        self,
        module: Any,
        target: str,
        entity_type: EntityType,
        client: httpx.AsyncClient,
        collector: ResultsCollector,
    ) -> None:
        assert self._cache is not None
        _load_dotenv_files(override=True)
        params: dict[str, Any] = {}
        for key in ("PDL_API_KEY", "GITHUB_API_KEY", "GRATARV_API_KEY", "VIRUSTOTAL_API_KEY", "VT_API_KEY"):
            val = os.environ.get(key)
            if val:
                params[key] = val
        params["github_token"] = params.get("GITHUB_API_KEY", "")
        vt_key = params.get("VIRUSTOTAL_API_KEY") or params.get("VT_API_KEY") or ""
        if getattr(module, "slug", "") == "virus_total" and vt_key:
            module.api_key = vt_key
        findings, edges = await module.probe(target, entity_type, client, self._cache, **params)
        collector.findings.extend(_flatten_items(findings))
        collector.edges.extend(_flatten_items(edges))

    async def _pivot_username_edges(
        self, collector: ResultsCollector, client: httpx.AsyncClient | None = None
    ) -> tuple[list[Finding], list[Edge]]:
        """Follow USERNAME edges from initial scan and run username-aware modules."""
        username_targets: dict[str, str] = {}
        seen_names: set[str] = set()

        for edge in _flatten_items(collector.edges):
            if not hasattr(edge, "entity_type_to"):
                continue
            to_type = getattr(edge, "entity_type_to", None)
            if getattr(to_type, "value", to_type) != EntityType.USERNAME.value:
                continue

            raw_target = getattr(edge, "target_entity", "") or ""
            value = self._strip_prefix(raw_target)
            if not value:
                continue

            norm = value.lower()
            if norm not in seen_names:
                seen_names.add(norm)
                username_targets[value] = edge.source_entity

        if not username_targets:
            return [], []

        applicable_modules = [
            m for m in self._modules
            if ModuleRegistry.can_handle_module(type(m), [EntityType.USERNAME])
        ]
        if not applicable_modules:
            return [], []

        own_client = client is None
        if own_client:
            client = httpx.AsyncClient(
                headers={"User-Agent": f"OsintSniper/{__version__}"}, timeout=self._timeout
            )

        console = Console(force_terminal=True)
        pivot_findings: list[Finding] = []
        pivot_edges: list[Edge] = []

        for mod in applicable_modules:
            slug = getattr(mod, "slug", "")
            for bare_username in username_targets:
                key = (slug, bare_username.lower())
                if key in self._pivoted_keys:
                    continue
                self._pivoted_keys.add(key)

                p_findings, p_edges = await self._probe_module_on_pivot(
                    mod, [bare_username], client
                )
                pivot_findings.extend(_flatten_items(p_findings))
                pivot_edges.extend(_flatten_items(p_edges))
                console.print(f"  [bold green][+][/bold green] {slug} [dim](pivot: {bare_username})[/dim]")

        if own_client:
            await client.aclose()

        return pivot_findings, pivot_edges

    async def _probe_module_on_pivot(
        self,
        module: Any,
        targets: list[str],
        client: httpx.AsyncClient,
    ) -> tuple[list[Finding], list[Edge]]:
        """Probe a single USERNAME module on all pivot targets."""
        assert self._cache is not None
        params: dict[str, Any] = {}
        for key in ("PDL_API_KEY", "GITHUB_API_KEY", "GRATARV_API_KEY"):
            val = os.environ.get(key)
            if val:
                params[key] = val
        params["github_token"] = params.get("GITHUB_API_KEY", "")

        all_findings: list[Finding] = []
        all_edges: list[Edge] = []
        for target in targets:
            try:
                findings, edges = await module.probe(
                    target, EntityType.USERNAME, client, self._cache, **params
                )
                all_findings.extend(_flatten_items(findings))
                all_edges.extend(_flatten_items(edges))
            except Exception:
                pass

        return all_findings, all_edges

    def _persist(self, collector: ResultsCollector) -> None:
        collector.findings = _flatten_items(collector.findings)
        collector.edges = _flatten_items(collector.edges)

        out_dir = Path("output")
        out_dir.mkdir(exist_ok=True)
        timestamp = time.strftime("%Y%m%dT%H%M%S")

        json_path = out_dir / f"scan_{timestamp}.json"
        md_path = out_dir / f"scan_{timestamp}.md"

        data = {
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in collector.findings],
            "edges": [e.to_dict() if hasattr(e, "to_dict") else e for e in collector.edges],
            "errors": collector.errors,
        }
        json_path.write_text(json.dumps(data, indent=2, default=str))

        lines: list[str] = []
        lines.append("# OsintSniper Scan Results\n")
        lines.append(f"Scan Time : {timestamp}\n")
        if collector.findings:
            lines.append("## Findings\n")
            for f in collector.findings:
                conf_pct = int(f.confidence * 100)
                lines.append(
                    f"- **[{f.entity_type.value:>6}]** _{conf_pct}%_ — {f.value} (from `{f.source}`)\n"
                )
        if collector.edges:
            lines.append("## Edges\n")
            for e in collector.edges:
                lines.append(
                    f"- [{e.discovery_source}] **{e.relation}**  `{e.source_entity}` → `{e.target_entity}`\n"
                )
        md_path.write_text("\n".join(lines))


__all__ = ["ScanEngine", "ModuleRegistry", "ResultsCollector", "_decrypt_env_value"]