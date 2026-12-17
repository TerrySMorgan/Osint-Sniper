"""VirusTotal lookup (malware scores for IPs / domains)"""

from __future__ import annotations

import inspect
from typing import Any

import httpx

from ..cache import CacheLayer
from ..models import Edge, EntityType, Finding
from .base import BaseModule


class VirusTotalModule(BaseModule):
    slug = "virus_total"
    supported_types = [EntityType.IP, EntityType.DOMAIN]

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key

    @staticmethod
    def parse_port_scan_result(result: dict[str, Any] | None) -> tuple[list[Finding], list[Edge]]:
        """Extract open-port findings and edges from a VirusTotal port scan result dict."""
        if not result:
            return [], []

        findings: list[Finding] = []
        edges: list[Edge] = []

        for port, info in result.items():
            if not isinstance(info, dict):
                continue
            status = str(info.get("status", "")).lower()
            service_name = info.get("name", "")
            if status == "open":
                findings.append(
                    Finding(
                        source="virus_total",
                        entity_type=EntityType.IP,
                        value=f"{port}/{service_name}" if service_name else str(port),
                        confidence=0.7,
                        metadata={"port": str(port), "service": service_name, "status": status},
                    )
                )
                edges.append(
                    Edge(
                        source_entity=str(port),
                        target_entity=service_name or "open_port",
                        relation="exposes_service",
                        discovery_source="virus_total",
                    )
                )

        return findings, edges

    async def probe(
        self, target: str, entity_type: EntityType, client: httpx.AsyncClient, cache: CacheLayer, **params: Any
    ) -> tuple[list[Finding], list[Edge]]:
        cached = self._cached_or_miss(cache, entity_type, target)
        if isinstance(cached, dict):
            payload = cached.get("data", cached) if isinstance(cached.get("data"), dict) else cached
            attrs = payload.get("attributes", {}) if isinstance(payload, dict) else {}
            stats = attrs.get("last_analysis_stats") or cached.get("last_analysis_stats") or {}
            if "confidence" in cached:
                confidence = float(cached["confidence"])
            elif isinstance(stats, dict) and "malicious" in stats:
                confidence = min(float(stats.get("malicious", 0)) / 10.0, 1.0)
            else:
                confidence = 0.8
            return [Finding(source=self.slug, entity_type=entity_type, value=target, confidence=confidence)], []

        type_val = getattr(entity_type, "value", str(entity_type)).lower()
        if type_val == "ip":
            endpoint = f"ip_addresses/{target}"
        else:
            endpoint = f"domains/{target}"

        url = f"https://www.virustotal.com/api/v3/{endpoint}"
        headers: dict[str, str] = {}
        api_key = (
            params.get("VIRUSTOTAL_API_KEY")
            or params.get("VT_API_KEY")
            or params.get("vt_api_key")
            or getattr(self, "api_key", None)
        )
        if api_key:
            headers["x-apikey"] = str(api_key).strip()

        resp = await self._hit(client, "GET", url, headers=headers or None)
        raw_data = resp.json()
        data: dict[str, Any] = await raw_data if inspect.isawaitable(raw_data) else raw_data

        attrs = data.get("data", {}).get("attributes", {}) if isinstance(data.get("data"), dict) else {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious_count = int(stats.get("malicious", 0))
        total_engines = sum(
            int(v)
            for v in (
                stats.get("malicious", 0),
                stats.get("suspicious", 0),
                stats.get("undetected", 0),
                stats.get("harmless", 0),
            )
        )

        confidence = malicious_count / max(total_engines, 1)
        findings: list[Finding] = [
            Finding(source=self.slug, entity_type=entity_type, value=target, confidence=min(confidence * 2, 1.0))
        ]
        edges: list[Edge] = []

        port_scan_result = attrs.get("last_port_scan", {}).get("result") if isinstance(attrs.get("last_port_scan"), dict) else None
        if port_scan_result:
            port_findings, port_edges = self.parse_port_scan_result(port_scan_result)
            findings.extend(port_findings)
            edges.extend(port_edges)

        dns_records = attrs.get("last_dns_records") or []
        if isinstance(dns_records, list):
            for record in dns_records:
                if not isinstance(record, dict):
                    continue
                rec_type = str(record.get("type", "")).upper()
                rec_val = record.get("value")
                if not rec_val:
                    continue
                if rec_type in {"A", "AAAA", "CNAME"}:
                    edges.append(
                        Edge(
                            source_entity=target,
                            target_entity=str(rec_val),
                            relation="resolved_to",
                            discovery_source=self.slug,
                        )
                    )

        if attrs.get("last_analysis_date"):
            findings[0].metadata["vt_score"] = malicious_count
            findings[0].metadata["total_engines"] = total_engines

        cache.set(self.slug, entity_type, target, "default", data)
        return findings, edges