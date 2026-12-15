"""Local FTS5 keyword search and scoped ranked retrieval for Ether."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

import aiosqlite

from ether.graph.crypto import ENC_PREFIX, CryptoEngine
from ether.graph.vector_index import VectorIndex

logger = logging.getLogger("ether.graph.search")

FTS5_ENABLED: bool = True

FTS_DDL = """
CREATE VIRTUAL TABLE IF NOT EXISTS fts_findings USING fts5(
    session_id,
    node_id UNINDEXED,
    schema_type,
    search_text,
    tokenize = 'unicode61'
);
"""

_TOKEN_RE = re.compile(r"[A-Za-z0-9\-_.:/]+")
_HAS_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _quote_fts_term(term: str) -> str:
    escaped = term.replace('"', '""')
    return f'"{escaped}"'


def tokenize_fts_query(query: str) -> List[str]:
    """Extract safe, deduplicated FTS5 tokens from a raw user query."""
    if not query or not query.strip():
        return []
    tokens: List[str] = []
    seen: set[str] = set()
    for match in _TOKEN_RE.findall(query):
        cleaned = match.strip("-_.:/")
        if not cleaned or not _HAS_ALNUM_RE.search(cleaned):
            continue
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            tokens.append(cleaned)
    return tokens


def build_fts5_match_expression(
    session_id: str,
    query: str,
    schema_type: Optional[str] = None,
) -> Optional[str]:
    """Build a session-scoped FTS5 MATCH expression from untrusted query text."""
    tokens = tokenize_fts_query(query)
    if not tokens:
        return None
    parts = [f"session_id : {_quote_fts_term(session_id)}"]
    if schema_type:
        parts.append(f"schema_type : {_quote_fts_term(schema_type)}")
    term_expr = " OR ".join(_quote_fts_term(tok) for tok in tokens)
    parts.append(f"search_text : ({term_expr})")
    return " AND ".join(parts)


def build_search_text(
    schema_type: str,
    pik: Dict[str, Any],
    data: Dict[str, Any],
    *,
    semantic_text: Optional[str] = None,
    redact_sensitive: bool = False,
) -> str:
    """Build normalized keyword-searchable text, redacting secrets for encrypted stores."""
    safe_pik = CryptoEngine.redact_finding_data(pik, replacement="") if redact_sensitive else pik
    safe_data = CryptoEngine.redact_finding_data(data, replacement="") if redact_sensitive else data

    parts: List[str] = [schema_type]

    def _collect_values(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if v is None:
                    continue
                if isinstance(v, (dict, list)):
                    _collect_values(v)
                else:
                    s = str(v).strip()
                    if s and not s.startswith(ENC_PREFIX):
                        parts.append(f"{k} {s}")
        elif isinstance(obj, list):
            for item in obj:
                _collect_values(item)
        else:
            s = str(obj).strip()
            if s and not s.startswith(ENC_PREFIX):
                parts.append(s)

    _collect_values(safe_pik)
    _collect_values(safe_data)
    if semantic_text and semantic_text.strip() and not redact_sensitive:
        parts.append(semantic_text.strip())

    return " ".join(parts)


def _hydrate_search_row(row: aiosqlite.Row, crypto_engine: Optional[Any] = None) -> Dict[str, Any]:
    item = dict(row)
    if isinstance(item.get("pik_json"), str):
        try:
            item["pik"] = json.loads(item["pik_json"])
        except Exception:
            pass
    if isinstance(item.get("data_json"), str):
        try:
            parsed_data = json.loads(item["data_json"])
            if crypto_engine is not None and isinstance(parsed_data, dict):
                parsed_data = crypto_engine.decrypt_finding_data(
                    item.get("schema_type", ""), parsed_data
                )
            item["data"] = parsed_data
        except Exception:
            pass
    return item


class FtsIndex:
    """Encapsulates SQLite FTS5 keyword indexing, lifecycle cleanup, and BM25 search."""

    def __init__(self) -> None:
        self.fts5_available: bool = bool(FTS5_ENABLED)

    async def initialize(self, db: aiosqlite.Connection) -> bool:
        """Create the optional fts_findings virtual table if FTS5 is available."""
        if not FTS5_ENABLED or not self.fts5_available:
            self.fts5_available = False
            logger.warning("Optional FTS5 index disabled, using exact/structured graph reads only")
            return False
        try:
            await db.execute(FTS_DDL)
            # A stable integer key permits indexed replacement. The node table's
            # implicit rowid can change under VACUUM.
            await db.execute("""CREATE TABLE IF NOT EXISTS fts_keys (
                docid INTEGER PRIMARY KEY, session_id TEXT NOT NULL, node_id TEXT NOT NULL,
                UNIQUE (session_id, node_id),
                FOREIGN KEY (session_id, node_id) REFERENCES nodes(session_id, id) ON DELETE CASCADE
            )""")
            self.fts5_available = True
            return True
        except sqlite3.OperationalError as exc:
            self.fts5_available = False
            logger.warning("Optional FTS5 index unavailable, degrading gracefully: %s", exc)
            return False

    async def sync_node_texts(
        self,
        db: aiosqlite.Connection,
        node_rows: List[Tuple[str, str, str]],
        session_id: str,
    ) -> None:
        """Upsert (node_id, schema_type, search_text) entries into fts_findings."""
        if not FTS5_ENABLED or not self.fts5_available or not node_rows:
            return

        deduped: Dict[str, Tuple[str, str, str]] = {}
        for nid, schema_type, search_text in node_rows:
            deduped[nid] = (nid, schema_type, search_text)

        key_params = [(session_id, nid) for nid in deduped]
        rows = list(deduped.values())
        nested = db.in_transaction
        if nested:
            await db.execute("SAVEPOINT replace_fts_nodes")
        try:
            await db.executemany(
                "INSERT OR IGNORE INTO fts_keys(session_id, node_id) VALUES (?, ?)",
                key_params,
            )
            # A single FTS write per page avoids flushing a segment per row.
            # Stay below the historical 999 SQLite bind parameter limit.
            for start in range(0, len(rows), 300):
                page = rows[start : start + 300]
                values = ",".join("(?, ?, ?)" for _ in page)
                await db.execute(
                    f"""WITH incoming(nid, schema_type, body) AS (VALUES {values})
                        INSERT OR REPLACE INTO fts_findings(rowid, session_id, node_id, schema_type, search_text)
                        SELECT k.docid, k.session_id, k.node_id, i.schema_type, i.body
                        FROM incoming i JOIN fts_keys k ON k.node_id = i.nid
                        WHERE k.session_id = ?""",
                    [value for row in page for value in row] + [session_id],
                )
        except sqlite3.OperationalError as exc:
            if nested:
                await db.execute("ROLLBACK TO replace_fts_nodes")
            if "no such table" in str(exc).lower() or "fts5" in str(exc).lower():
                self.fts5_available = False
                logger.warning("Optional FTS5 index unavailable during sync: %s", exc)
                return
            raise
        except BaseException:
            if nested:
                await db.execute("ROLLBACK TO replace_fts_nodes")
            raise
        finally:
            if nested:
                await db.execute("RELEASE replace_fts_nodes")

    async def delete_workspace_fts(self, db: aiosqlite.Connection, workspace_id: str) -> None:
        """Delete FTS5 entries associated with a workspace."""
        if not FTS5_ENABLED or not self.fts5_available:
            return
        try:
            await db.execute(
                """DELETE FROM fts_findings WHERE session_id IN (
                       SELECT id FROM sessions WHERE workspace_id = ?
                   )""",
                (workspace_id,),
            )
        except sqlite3.OperationalError as exc:
            logger.warning("Error deleting workspace FTS entries: %s", exc)

    async def delete_session_fts(self, db: aiosqlite.Connection, session_id: str) -> None:
        """Delete FTS5 entries associated with a session."""
        if not FTS5_ENABLED or not self.fts5_available:
            return
        try:
            await db.execute(
                "DELETE FROM fts_findings WHERE session_id = ?",
                (session_id,),
            )
        except sqlite3.OperationalError as exc:
            logger.warning("Error deleting session FTS entries: %s", exc)

    async def purge_stale_fts(self, db: aiosqlite.Connection, session_id: str, cutoff: str) -> None:
        """Delete FTS5 entries for stale nodes older than cutoff."""
        if not FTS5_ENABLED or not self.fts5_available:
            return
        try:
            await db.execute(
                """DELETE FROM fts_findings
                   WHERE session_id = ?
                     AND node_id IN (
                         SELECT id FROM nodes
                         WHERE session_id = ?
                           AND status = 'stale'
                           AND datetime(last_seen_at) < datetime(?)
                     )""",
                (session_id, session_id, cutoff),
            )
        except sqlite3.OperationalError as exc:
            logger.warning("Error purging stale FTS entries: %s", exc)

    async def keyword_search(
        self,
        db: aiosqlite.Connection,
        session_id: str,
        query: str,
        limit: int = 10,
        schema_type: Optional[str] = None,
        include_stale: bool = False,
        crypto_engine: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        """Session-scoped BM25 keyword search over fts_findings."""
        if limit <= 0 or not FTS5_ENABLED or not self.fts5_available:
            return []
        match_expr = build_fts5_match_expression(session_id, query, schema_type=schema_type)
        if not match_expr:
            return []

        db.row_factory = aiosqlite.Row
        sql = """
            SELECT n.*, bm25(fts_findings) AS bm25_score
            FROM fts_findings
            JOIN nodes n
              ON fts_findings.session_id = n.session_id
             AND fts_findings.node_id = n.id
            WHERE fts_findings MATCH ?
              AND fts_findings.session_id = ?
              AND n.session_id = ?
        """
        params: List[Any] = [match_expr, session_id, session_id]

        if not include_stale:
            sql += " AND n.status != 'stale'"
        if schema_type:
            sql += " AND n.schema_type = ?"
            params.append(schema_type)

        sql += " ORDER BY bm25_score ASC, n.id ASC LIMIT ?"
        params.append(limit)

        try:
            cursor = await db.execute(sql, params)
            rows = await cursor.fetchall()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower() or "fts5" in str(exc).lower():
                logger.warning("Optional FTS5 index unavailable during query: %s", exc)
                return []
            raise

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = _hydrate_search_row(row, crypto_engine=crypto_engine)
            raw_bm25 = float(item.get("bm25_score", 0.0))
            magnitude = max(0.0, -raw_bm25)
            keyword_score = round(magnitude / (1.0 + magnitude), 4) if magnitude > 0 else 0.0001
            item["keyword_score"] = keyword_score
            item["score"] = keyword_score
            item["match_type"] = "keyword"
            item["authoritative"] = False
            results.append(item)
        return results


class GraphSearchEngine:
    """Scoped ranked search prioritizing exact/structured retrieval over FTS5 and sqlite-vec."""

    def __init__(self, fts_index: FtsIndex, vector_index: VectorIndex) -> None:
        self.fts_index = fts_index
        self.vector_index = vector_index

    async def exact_search(
        self,
        db: aiosqlite.Connection,
        session_id: str,
        query: str = "",
        limit: int = 10,
        schema_type: Optional[str] = None,
        node_id: Optional[str] = None,
        anchor_hash: Optional[str] = None,
        pik: Optional[Dict[str, Any]] = None,
        include_stale: bool = False,
        crypto_engine: Optional[Any] = None,
    ) -> List[Dict[str, Any]]:
        """Execute deterministic exact-identity and structured filter retrieval."""
        if limit <= 0:
            return []

        db.row_factory = aiosqlite.Row
        conditions: List[str] = ["n.session_id = ?"]
        params: List[Any] = [session_id]

        if not include_stale:
            conditions.append("n.status != 'stale'")
        if schema_type:
            conditions.append("n.schema_type = ?")
            params.append(schema_type)

        has_structured_predicate = False
        if node_id:
            conditions.append("n.id = ?")
            params.append(node_id)
            has_structured_predicate = True
        elif pik is not None:
            pik_str = json.dumps(pik, sort_keys=True)
            if schema_type:
                computed_id = hashlib.sha256(f"{schema_type}:{pik_str}".encode()).hexdigest()
                conditions.append("n.id = ?")
                params.append(computed_id)
            else:
                conditions.append("n.pik_json = ?")
                params.append(pik_str)
            has_structured_predicate = True
        elif anchor_hash:
            conditions.append("n.anchor_hash = ?")
            params.append(anchor_hash)
            has_structured_predicate = True
        else:
            q_stripped = query.strip()
            if q_stripped:
                if _SHA256_HEX_RE.match(q_stripped.lower()):
                    conditions.append("n.id = ?")
                    params.append(q_stripped.lower())
                    has_structured_predicate = True
                elif schema_type is None:
                    conditions.append("(n.anchor_hash = ? OR n.schema_type = ?)")
                    params.extend([q_stripped, q_stripped])
                    has_structured_predicate = True
            elif schema_type is not None:
                has_structured_predicate = True

        if not has_structured_predicate:
            return []

        sql = (
            f"SELECT n.* FROM nodes n WHERE {' AND '.join(conditions)} "
            "ORDER BY n.updated_at DESC, n.id ASC LIMIT ?"
        )
        params.append(limit)
        cursor = await db.execute(sql, params)
        rows = await cursor.fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = _hydrate_search_row(row, crypto_engine=crypto_engine)
            item["score"] = 1.0
            item["match_type"] = "exact"
            item["tier_rank"] = 0
            item["authoritative"] = True
            results.append(item)
        return results

    async def search(
        self,
        db: aiosqlite.Connection,
        session_id: str,
        query: str = "",
        limit: int = 10,
        schema_type: Optional[str] = None,
        node_id: Optional[str] = None,
        anchor_hash: Optional[str] = None,
        pik: Optional[Dict[str, Any]] = None,
        include_stale: bool = False,
        use_semantic: bool = True,
        min_semantic_score: float = 0.0,
        crypto_engine: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Run scoped ranked search: exact/structured -> FTS5 keyword -> optional sqlite-vec."""
        fts_available = bool(FTS5_ENABLED and self.fts_index.fts5_available)
        vec_available = bool(self.vector_index.sqlite_vec_available)

        unavailable_indexes: List[str] = []
        if not fts_available:
            unavailable_indexes.append("fts5")
        if use_semantic and not vec_available:
            unavailable_indexes.append("sqlite_vec")

        exact_rows = await self.exact_search(
            db,
            session_id=session_id,
            query=query,
            limit=limit,
            schema_type=schema_type,
            node_id=node_id,
            anchor_hash=anchor_hash,
            pik=pik,
            include_stale=include_stale,
            crypto_engine=crypto_engine,
        )

        keyword_rows: List[Dict[str, Any]] = []
        if query.strip() and fts_available and limit > 0:
            keyword_rows = await self.fts_index.keyword_search(
                db,
                session_id=session_id,
                query=query,
                limit=limit,
                schema_type=schema_type,
                include_stale=include_stale,
                crypto_engine=crypto_engine,
            )

        semantic_rows: List[Dict[str, Any]] = []
        if use_semantic and query.strip() and vec_available and limit > 0:
            semantic_rows = await self.vector_index.semantic_search(
                db,
                session_id=session_id,
                query=query,
                limit=limit,
                min_score=min_semantic_score,
                schema_type=schema_type,
                include_stale=include_stale,
            )
            if crypto_engine is not None:
                for item in semantic_rows:
                    if isinstance(item.get("data"), dict):
                        item["data"] = crypto_engine.decrypt_finding_data(
                            item.get("schema_type", ""), item["data"]
                        )

        merged: Dict[str, Dict[str, Any]] = {}

        for item in exact_rows:
            merged[item["id"]] = item

        for item in keyword_rows:
            nid = item["id"]
            if nid in merged:
                merged[nid]["keyword_score"] = item["keyword_score"]
                continue
            item["tier_rank"] = 1
            merged[nid] = item

        for item in semantic_rows:
            nid = item["id"]
            similarity = float(item.get("similarity", 0.0))
            if nid in merged:
                existing = merged[nid]
                existing["similarity"] = similarity
                existing["distance"] = item.get("distance")
                if existing["tier_rank"] == 1:
                    existing["match_type"] = "hybrid"
                    kw = float(existing.get("keyword_score", 0.0))
                    existing["score"] = min(0.9999, round(kw + (0.05 * similarity), 4))
                continue
            item["tier_rank"] = 2
            item["match_type"] = "semantic"
            item["score"] = round(similarity * 0.5, 4)
            item["authoritative"] = False
            merged[nid] = item

        ordered = sorted(
            merged.values(),
            key=lambda r: (int(r.get("tier_rank", 9)), -float(r.get("score", 0.0)), str(r["id"])),
        )[: max(0, limit)]

        return {
            "session_id": session_id,
            "query": query,
            "results": ordered,
            "total_returned": len(ordered),
            "indexes": {
                "exact": True,
                "fts5": fts_available,
                "sqlite_vec": vec_available,
            },
            "degraded": bool(unavailable_indexes),
            "unavailable_indexes": unavailable_indexes,
        }
