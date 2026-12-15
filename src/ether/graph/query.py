"""Strict, parameterized, bounded projected node queries and recursive CTE edge traversal."""

from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import aiosqlite

DEFAULT_QUERY_LIMIT = 100
MAX_QUERY_LIMIT = 1000
MAX_IN_VALUES = 500
MAX_TRAVERSAL_DEPTH = 10

RAW_NODE_COLUMNS: Tuple[str, ...] = (
    "session_id",
    "id",
    "schema_type",
    "pik_json",
    "data_json",
    "status",
    "action_id",
    "created_action_id",
    "observation_count",
    "ttl_seconds",
    "anchor_hash",
    "last_seen_at",
    "created_at",
    "updated_at",
)

VIRTUAL_NODE_FIELDS: Dict[str, str] = {
    "pik": "pik_json",
    "data": "data_json",
}

ALLOWED_NODE_PROJECTION_FIELDS: frozenset[str] = frozenset(RAW_NODE_COLUMNS) | frozenset(
    VIRTUAL_NODE_FIELDS
)

DEFAULT_NODE_PROJECTION: Tuple[str, ...] = (
    "id",
    "schema_type",
    "status",
    "action_id",
    "observation_count",
    "updated_at",
)

ALLOWED_ORDER_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "schema_type",
        "status",
        "action_id",
        "created_action_id",
        "observation_count",
        "ttl_seconds",
        "anchor_hash",
        "last_seen_at",
        "created_at",
        "updated_at",
    }
)

DEFAULT_NODE_ORDER_BY: Tuple[Tuple[str, str], ...] = (
    ("updated_at", "DESC"),
    ("id", "ASC"),
)

_STRING_IN_FILTERS: frozenset[str] = frozenset(
    {
        "id",
        "schema_type",
        "status",
        "action_id",
        "created_action_id",
        "anchor_hash",
    }
)

_INT_COMPARISON_FILTERS: frozenset[str] = frozenset({"observation_count", "ttl_seconds"})

_TIMESTAMP_BOUND_FILTERS: Dict[str, Tuple[str, str]] = {
    "updated_after": ("updated_at", ">="),
    "updated_before": ("updated_at", "<="),
    "created_after": ("created_at", ">="),
    "created_before": ("created_at", "<="),
    "last_seen_after": ("last_seen_at", ">="),
    "last_seen_before": ("last_seen_at", "<="),
}

_COMPARISON_OPS: Dict[str, str] = {
    "eq": "=",
    "ne": "!=",
    "gt": ">",
    "gte": ">=",
    "lt": "<",
    "lte": "<=",
}

ALLOWED_WHERE_FIELDS: frozenset[str] = (
    frozenset({"session_id"})
    | _STRING_IN_FILTERS
    | _INT_COMPARISON_FILTERS
    | frozenset(_TIMESTAMP_BOUND_FILTERS)
)

ALLOWED_TRAVERSAL_DIRECTIONS: frozenset[str] = frozenset({"outbound", "inbound", "both"})

_PATH_SEP = chr(31)


def _validate_int_bound(
    value: Any,
    name: str,
    *,
    min_value: int,
    max_value: Optional[int] = None,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, got {type(value).__name__}")
    if value < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value}")
    if max_value is not None and value > max_value:
        raise ValueError(f"{name} must be <= {max_value}, got {value}")
    return value


def _validate_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _validate_str_sequence(values: Any, name: str) -> List[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValueError(f"{name} must be a non-empty sequence of strings")
    items = list(values)
    if not items:
        raise ValueError(f"{name} must not be empty")
    if len(items) > MAX_IN_VALUES:
        raise ValueError(f"{name} exceeds maximum of {MAX_IN_VALUES} values")
    for item in items:
        if not isinstance(item, str) or not item:
            raise ValueError(f"{name} entries must be non-empty strings")
    return items


def _resolve_session_id(
    session_id: Optional[str],
    where: Optional[Mapping[str, Any]],
) -> str:
    if where is not None and not isinstance(where, Mapping):
        raise ValueError("where must be a mapping")
    where_sid = where.get("session_id") if where is not None else None
    if where_sid is not None:
        _validate_non_empty_str(where_sid, "where['session_id']")
    if session_id is not None:
        _validate_non_empty_str(session_id, "session_id")
    if session_id is not None and where_sid is not None and session_id != where_sid:
        raise ValueError("Conflicting session_id in argument and where filter")
    resolved = session_id if session_id is not None else where_sid
    if resolved is None:
        raise ValueError("session_id is required for isolated node queries")
    return resolved


def _normalize_projection(
    projection: Optional[Sequence[str]],
    *,
    has_crypto: bool,
) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """Return (requested_fields, sql_columns_to_select)."""
    fields = DEFAULT_NODE_PROJECTION if projection is None else tuple(projection)
    if not fields:
        raise ValueError("projection must not be empty")

    seen: set[str] = set()
    ordered_fields: List[str] = []
    sql_cols: List[str] = []
    seen_sql: set[str] = set()

    for field in fields:
        if not isinstance(field, str) or field not in ALLOWED_NODE_PROJECTION_FIELDS:
            raise ValueError(f"Unsupported projection field: {field!r}")
        if field in seen:
            continue
        seen.add(field)
        ordered_fields.append(field)
        sql_col = VIRTUAL_NODE_FIELDS.get(field, field)
        if sql_col not in seen_sql:
            seen_sql.add(sql_col)
            sql_cols.append(sql_col)

    # Crypto decryption of `data` requires `schema_type`.
    if has_crypto and "data" in seen and "schema_type" not in seen_sql:
        seen_sql.add("schema_type")
        sql_cols.append("schema_type")

    return tuple(ordered_fields), tuple(sql_cols)


def _normalize_order_by(order_by: Sequence[Tuple[str, str]]) -> str:
    if not order_by:
        raise ValueError("order_by must not be empty")
    clauses: List[str] = []
    seen_cols: set[str] = set()
    for entry in order_by:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            raise ValueError(f"Invalid order_by entry: {entry!r}")
        col, direction = entry
        if not isinstance(col, str) or col not in ALLOWED_ORDER_FIELDS:
            raise ValueError(f"Unsupported order_by field: {col!r}")
        if not isinstance(direction, str) or direction.upper() not in ("ASC", "DESC"):
            raise ValueError(f"Unsupported order_by direction: {direction!r}")
        clauses.append(f"{col} {direction.upper()}")
        seen_cols.add(col)
    if "id" not in seen_cols:
        clauses.append("id ASC")
    return ", ".join(clauses)


def _build_where_clause(
    resolved_session_id: str,
    where: Optional[Mapping[str, Any]],
    include_stale: bool,
) -> Tuple[str, List[Any]]:
    conditions: List[str] = ["session_id = ?"]
    params: List[Any] = [resolved_session_id]

    if where is not None:
        if not isinstance(where, Mapping):
            raise ValueError("where must be a mapping")
        for key in where:
            if key not in ALLOWED_WHERE_FIELDS:
                raise ValueError(f"Unsupported filter field: {key!r}")

        for key, value in where.items():
            if key == "session_id":
                continue
            if key in _STRING_IN_FILTERS:
                if isinstance(value, str):
                    if not value:
                        raise ValueError(f"where[{key!r}] must be a non-empty string")
                    conditions.append(f"{key} = ?")
                    params.append(value)
                else:
                    items = _validate_str_sequence(value, f"where[{key!r}]")
                    placeholders = ", ".join("?" for _ in items)
                    conditions.append(f"{key} IN ({placeholders})")
                    params.extend(items)
            elif key in _INT_COMPARISON_FILTERS:
                if isinstance(value, int) and not isinstance(value, bool):
                    conditions.append(f"{key} = ?")
                    params.append(value)
                elif isinstance(value, Mapping) and value:
                    for op_name, op_val in value.items():
                        if op_name not in _COMPARISON_OPS:
                            raise ValueError(f"Unsupported operator {op_name!r} for where[{key!r}]")
                        op_int = _validate_int_bound(
                            op_val, f"where[{key!r}][{op_name!r}]", min_value=0
                        )
                        conditions.append(f"{key} {_COMPARISON_OPS[op_name]} ?")
                        params.append(op_int)
                else:
                    raise ValueError(
                        f"where[{key!r}] must be an integer or non-empty operator mapping"
                    )
            elif key in _TIMESTAMP_BOUND_FILTERS:
                ts_val = _validate_non_empty_str(value, f"where[{key!r}]")
                col, op = _TIMESTAMP_BOUND_FILTERS[key]
                conditions.append(f"{col} {op} ?")
                params.append(ts_val)

    if not include_stale and (where is None or "status" not in where):
        conditions.append("status != 'stale'")

    return " AND ".join(conditions), params


def _project_node_row(
    row: aiosqlite.Row,
    requested_fields: Tuple[str, ...],
    crypto_engine: Any = None,
) -> Dict[str, Any]:
    raw_dict = dict(row)
    result: Dict[str, Any] = {}
    for field in requested_fields:
        if field == "pik":
            result["pik"] = _parse_json_object(raw_dict.get("pik_json"))
        elif field == "data":
            data = _parse_json_object(raw_dict.get("data_json"))
            if crypto_engine is not None:
                schema_type = raw_dict.get("schema_type", "")
                data = crypto_engine.decrypt_finding_data(schema_type, data)
            result["data"] = data
        else:
            result[field] = raw_dict[field]
    return result


def _parse_json_object(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


async def query_nodes_projected(
    db: aiosqlite.Connection,
    *,
    where: Optional[Mapping[str, Any]] = None,
    projection: Optional[Sequence[str]] = None,
    limit: int = DEFAULT_QUERY_LIMIT,
    session_id: Optional[str] = None,
    offset: int = 0,
    order_by: Sequence[Tuple[str, str]] = DEFAULT_NODE_ORDER_BY,
    include_stale: bool = False,
    crypto_engine: Any = None,
) -> List[Dict[str, Any]]:
    """Execute a strict, parameterized, bounded projected query on nodes."""
    resolved_sid = _resolve_session_id(session_id, where)
    validated_limit = _validate_int_bound(limit, "limit", min_value=1, max_value=MAX_QUERY_LIMIT)
    validated_offset = _validate_int_bound(offset, "offset", min_value=0)
    requested_fields, sql_cols = _normalize_projection(
        projection, has_crypto=crypto_engine is not None
    )
    order_sql = _normalize_order_by(order_by)
    where_sql, params = _build_where_clause(resolved_sid, where, include_stale)

    select_sql = ", ".join(sql_cols)
    stmt = f"SELECT {select_sql} FROM nodes WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?"
    params.extend([validated_limit, validated_offset])

    db.row_factory = aiosqlite.Row
    async with db.execute(stmt, params) as cursor:
        rows = await cursor.fetchall()
    return [_project_node_row(row, requested_fields, crypto_engine) for row in rows]


async def traverse_edges_cte(
    db: aiosqlite.Connection,
    *,
    session_id: str,
    start_node_id: str,
    direction: str = "outbound",
    relation_types: Optional[Sequence[str]] = None,
    max_depth: int = 3,
    limit: int = 200,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """Execute a cycle-safe, session-isolated recursive CTE edge traversal."""
    _validate_non_empty_str(session_id, "session_id")
    _validate_non_empty_str(start_node_id, "start_node_id")
    if _PATH_SEP in start_node_id:
        raise ValueError("Invalid node identifier")
    if direction not in ALLOWED_TRAVERSAL_DIRECTIONS:
        raise ValueError(f"Unsupported traversal direction: {direction!r}")

    validated_depth = _validate_int_bound(
        max_depth, "max_depth", min_value=1, max_value=MAX_TRAVERSAL_DEPTH
    )
    validated_limit = _validate_int_bound(limit, "limit", min_value=1, max_value=MAX_QUERY_LIMIT)
    validated_offset = _validate_int_bound(offset, "offset", min_value=0)

    rel_filter_sql = ""
    rel_params: List[str] = []
    if relation_types is not None:
        rel_items = _validate_str_sequence(relation_types, "relation_types")
        placeholders = ", ".join("?" for _ in rel_items)
        rel_filter_sql = f" AND e.relation_type IN ({placeholders})"
        rel_params.extend(rel_items)

    # Build step expressions per direction while keeping SQL strictly static/parameterized.
    if direction == "outbound":
        base_join = "e.source_id = ?"
        base_from = "e.source_id"
        base_to = "e.target_id"
        rec_join = "e.source_id = t.to_node_id"
        rec_from = "e.source_id"
        rec_to = "e.target_id"
    elif direction == "inbound":
        base_join = "e.target_id = ?"
        base_from = "e.target_id"
        base_to = "e.source_id"
        rec_join = "e.target_id = t.to_node_id"
        rec_from = "e.target_id"
        rec_to = "e.source_id"
    else:
        base_join = "(e.source_id = ? OR e.target_id = ?)"
        base_from = "CASE WHEN e.source_id = ? THEN e.source_id ELSE e.target_id END"
        base_to = "CASE WHEN e.source_id = ? THEN e.target_id ELSE e.source_id END"
        rec_join = "(e.source_id = t.to_node_id OR e.target_id = t.to_node_id)"
        rec_from = "CASE WHEN e.source_id = t.to_node_id THEN e.source_id ELSE e.target_id END"
        rec_to = "CASE WHEN e.source_id = t.to_node_id THEN e.target_id ELSE e.source_id END"

    initial_path = f"{_PATH_SEP}{start_node_id}{_PATH_SEP}"

    stmt = f"""
    WITH RECURSIVE traversal(
        session_id,
        source_id,
        target_id,
        relation_type,
        action_id,
        depth,
        from_node_id,
        to_node_id,
        path
    ) AS (
        SELECT
            e.session_id,
            e.source_id,
            e.target_id,
            e.relation_type,
            e.action_id,
            1 AS depth,
            {base_from} AS from_node_id,
            {base_to} AS to_node_id,
            ? || ({base_to}) || ? AS path
        FROM edges e
        WHERE e.session_id = ?
          AND {base_join}{rel_filter_sql}
          AND ({base_to}) != ?

        UNION ALL

        SELECT
            e.session_id,
            e.source_id,
            e.target_id,
            e.relation_type,
            e.action_id,
            t.depth + 1 AS depth,
            {rec_from} AS from_node_id,
            {rec_to} AS to_node_id,
            t.path || ({rec_to}) || ? AS path
        FROM edges e
        JOIN traversal t ON e.session_id = t.session_id AND {rec_join}
        WHERE t.depth < ?{rel_filter_sql}
          AND instr(t.path, ? || ({rec_to}) || ?) = 0
        ORDER BY 6, 2, 3, 4, 7, 8
        LIMIT ?
    )
    SELECT
        session_id,
        source_id,
        target_id,
        relation_type,
        action_id,
        depth,
        from_node_id,
        to_node_id
    FROM traversal
    ORDER BY depth ASC, source_id ASC, target_id ASC, relation_type ASC
    LIMIT ? OFFSET ?
    """

    params: List[Any] = []
    if direction == "both":
        params.extend([start_node_id, start_node_id, initial_path, start_node_id, _PATH_SEP])
        params.extend([session_id, start_node_id, start_node_id])
        params.extend(rel_params)
        params.extend([start_node_id, start_node_id])
    else:
        params.extend([initial_path, _PATH_SEP, session_id, start_node_id])
        params.extend(rel_params)
        params.append(start_node_id)

    params.append(_PATH_SEP)
    params.append(validated_depth)
    params.extend(rel_params)
    params.extend([_PATH_SEP, _PATH_SEP])
    params.append(validated_limit + validated_offset)
    params.extend([validated_limit, validated_offset])

    db.row_factory = aiosqlite.Row
    async with db.execute(stmt, params) as cursor:
        rows = await cursor.fetchall()
    return [dict(row) for row in rows]
