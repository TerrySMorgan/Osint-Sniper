"""SQLite-backed cache with TTL expiration + entity/edge persistence."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .models import Edge, EntityType


_DEFAULT_DB = "osintsniper.db"
_DEFAULT_TTL = 3600  # 1 hour default TTL


def _ensure_tables(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS entities (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            entity_type TEXT   NOT NULL CHECK(entity_type IN ('ip','email','domain','username')),
            value       TEXT   NOT NULL,
            created_at  REAL   NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS uq_entity ON entities (entity_type, value);

        CREATE TABLE IF NOT EXISTS cache (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            source      TEXT   NOT NULL,
            entity_type TEXT   NOT NULL CHECK(entity_type IN ('ip','email','domain','username')),
            value       TEXT   NOT NULL,
            result_key  TEXT   NOT NULL,
            payload     BLOB   NOT NULL,
            cached_at   REAL   NOT NULL,
            ttl         INTEGER NOT NULL DEFAULT 3600,
            expires_at  REAL   NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS uq_cache_lookup
            ON cache (source, entity_type, value, result_key);

        CREATE TABLE IF NOT EXISTS edges (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            source_entity   TEXT   DEFAULT NULL,
            target_entity   TEXT   DEFAULT NULL,
            relation        TEXT   NOT NULL,
            discovery_source TEXT  NOT NULL,
            timestamp       REAL   NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_edges_src ON edges (source_entity);
        CREATE INDEX IF NOT EXISTS idx_edges_tgt ON edges (target_entity);
        """
    )


class CacheLayer:
    """Thin wrapper around the local SQLite database."""

    def __init__(self, db_path: str | None = None) -> None:
        self._path = Path(db_path) if db_path else Path(_DEFAULT_DB)

    @contextmanager
    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._path))
        conn.row_factory = sqlite3.Row
        _ensure_tables(conn)
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def store_entity(self, entity_type: EntityType, value: str) -> int | None:
        now = time.time()
        with self._conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO entities (entity_type, value, created_at) VALUES (?, ?, ?)",
                (entity_type.value, value, now),
            )
            row = conn.execute(
                "SELECT id FROM entities WHERE entity_type = ? AND value = ?",
                (entity_type.value, value),
            ).fetchone()
            return row["id"] if row else None

    def upsert_entity(self, entity_type: EntityType, value: str) -> int:
        now = time.time()
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT id FROM entities WHERE entity_type = ? AND value = ?",
                (entity_type.value, value),
            ).fetchone()
            if existing:
                conn.execute("UPDATE entities SET created_at = ? WHERE id = ?", (now, existing["id"]))
                return existing["id"]
            conn.execute(
                "INSERT INTO entities (entity_type, value, created_at) VALUES (?, ?, ?)",
                (entity_type.value, value, now),
            )
            row = conn.execute(
                "SELECT id FROM entities WHERE entity_type = ? AND value = ?",
                (entity_type.value, value),
            ).fetchone()
            return row["id"] if row else 0

    def make_result_key(self, source: str, **params: Any) -> str:
        canonical = json.dumps({"source": source, "params": dict(sorted(params.items()))}, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()[:16]

    def get(self, source: str, entity_type: EntityType, value: str, result_key: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT payload FROM cache WHERE source=? AND entity_type=? AND value=? AND result_key=? AND expires_at > ?",
                (source, entity_type.value, value, result_key, time.time()),
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def set(self, source: str, entity_type: EntityType, value: str, result_key: str, payload: Any, ttl: int = _DEFAULT_TTL) -> None:
        now = time.time()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO cache (source, entity_type, value, result_key, payload, cached_at, ttl, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(source, entity_type, value, result_key)
                   DO UPDATE SET payload=excluded.payload, cached_at=excluded.cached_at, expires_at=excluded.expires_at""",
                (source, entity_type.value, value, result_key, json.dumps(payload), now, ttl, now + ttl),
            )

    def refresh_key(self, source: str, entity_type: EntityType, value: str, result_key: str) -> None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT ttl FROM cache WHERE source=? AND entity_type=? AND value=? AND result_key=?",
                (source, entity_type.value, value, result_key),
            ).fetchone()
            ttl = row["ttl"] if row else _DEFAULT_TTL
            now = time.time()
            conn.execute(
                "UPDATE cache SET expires_at = ? WHERE source=? AND entity_type=? AND value=? AND result_key=?",
                (now + ttl, source, entity_type.value, value, result_key),
            )

    def refresh_all(self) -> None:
        with self._conn() as conn:
            rows = conn.execute("SELECT id, ttl FROM cache").fetchall()
            now = time.time()
            for row in rows:
                ttl = row["ttl"] if row["ttl"] else _DEFAULT_TTL
                conn.execute(
                    "UPDATE cache SET expires_at = ? WHERE id=?",
                    (now + ttl, row["id"]),
                )

    def store_edge(self, edge: Edge, source_id: int | str | None = None, target_id: int | str | None = None) -> None:
        src_val = edge.source_entity or (str(source_id) if source_id is not None else None)
        tgt_val = edge.target_entity or (str(target_id) if target_id is not None else None)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO edges (source_entity, target_entity, relation, discovery_source, timestamp) VALUES (?, ?, ?, ?, ?)",
                (src_val, tgt_val, edge.relation, edge.discovery_source, edge.timestamp.timestamp()),
            )

    def query_pivots(self, entity_type: str, value: str) -> dict[str, Any]:
        results = {
            "target": {"type": entity_type, "value": value},
            "edges": [],
            "paths": [],
        }
        with self._conn() as conn:
            entity_row = conn.execute(
                "SELECT id FROM entities WHERE entity_type=? AND value=?",
                (entity_type, value),
            ).fetchone()
            if not entity_row:
                eid = self.upsert_entity(EntityType(entity_type), value)  # type: ignore[arg-type]
                start_id = eid
            else:
                start_id = entity_row["id"]
            _ = start_id

            direct_out = conn.execute(
                """SELECT e.relation, e.discovery_source, e.target_entity AS target_value, et.entity_type AS target_type
                   FROM edges e
                   LEFT JOIN entities et ON et.value = e.target_entity
                   WHERE e.source_entity = ?""",
                (value,),
            ).fetchall()

            direct_in = conn.execute(
                """SELECT e.relation, e.discovery_source, e.source_entity AS source_value, et.entity_type AS source_type
                   FROM edges e
                   LEFT JOIN entities et ON et.value = e.source_entity
                   WHERE e.target_entity = ?""",
                (value,),
            ).fetchall()

            for row in direct_out:
                results["edges"].append({
                    "direction": "out",
                    "relation": row["relation"],
                    "source_type": entity_type,
                    "source_value": value,
                    "target_type": row["target_type"],
                    "target_value": row["target_value"],
                    "discovery_source": row["discovery_source"],
                })

            for row in direct_in:
                results["edges"].append({
                    "direction": "in",
                    "relation": row["relation"],
                    "source_type": row["source_type"],
                    "source_value": row["source_value"],
                    "target_type": entity_type,
                    "target_value": value,
                    "discovery_source": row["discovery_source"],
                })

            chains = conn.execute(
                """SELECT e1.relation AS r1, e2.relation AS r2,
                          et2.entity_type AS t2_type, et2.value AS t2_value,
                          et3.entity_type AS t3_type, et3.value AS t3_value
                   FROM edges e1
                   JOIN entities et2 ON e1.target_entity = et2.value
                   LEFT JOIN edges e2 ON e2.source_entity = et2.value AND e2.source_entity != ?
                   LEFT JOIN entities et3 ON e2.target_entity = et3.value
                   WHERE e1.source_entity = ?""",
                (value, value),
            ).fetchall()

            for chain in chains:
                path_entry = [
                    {"type": entity_type, "value": value},
                    {"type": chain["t2_type"], "value": chain["t2_value"]},
                ]
                if chain["t3_type"]:
                    path_entry.append({"type": chain["t3_type"], "value": chain["t3_value"]})
                    results["paths"].append({
                        "hops": path_entry,
                        "relations": [chain["r1"], chain["r2"]],
                    })
                else:
                    results["paths"].append({
                        "hops": path_entry,
                        "relations": [chain["r1"]],
                    })

        return results


__all__ = ["CacheLayer"]