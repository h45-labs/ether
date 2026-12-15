"""Agent Telemetry & Context Compiler for Ether.

Compiles deterministic, token-budgeted graph snapshots and set-theoretic graph deltas
for autonomous agents, fulfilling Epoch 2 (Agent Telemetry Protocol).
"""

import hashlib
import heapq
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple, Union, cast

from ether.common.algorithms import _ReverseStr, top_k_budget
from ether.config import TelemetrySettings
from ether.graph.analytics import GraphAnalyticsEngine
from ether.graph.identity import IdentityAnchoringEngine
from ether.graph.store import GraphStore, SessionSealedError
from ether.schemas import vocabulary as vocab
from ether.schemas.base import BaseFinding


def _parse_timestamp(val: Any) -> float:
    """Parse float, integer, ISO string, or SQLite timestamp into float epoch seconds."""
    if val is None:
        return 0.0
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, datetime):
        return val.timestamp()
    if isinstance(val, str):
        val = val.strip()
        try:
            return datetime.fromisoformat(val).timestamp()
        except Exception:
            pass
        try:
            return (
                datetime.strptime(val, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            )
        except Exception:
            pass
    return 0.0


class GraphTelemetryCompiler:
    """Compiles point-in-time graph state snapshots and semantic diffs for AI agents.

    Uses bounded top-k heap selection (`O(N log K)`) to pack the highest-utility findings
    into a strict token window (`chars_per_token = 4.0`, minimum 1 token/finding) with
    deterministic tie-breaking on stable SHA-256 identity, and produces set-theoretic
    graph deltas for incremental agent reasoning loops.
    """

    _STATUS_CONFIDENCE_BONUS: Dict[str, float] = {
        "confirmed": 2.0,
        "proposed": 0.0,
        "flapping": -5.0,
        "stale": -10.0,
    }
    _CRITICAL_PORT_RE: re.Pattern[str] = re.compile(
        r'"port"\s*:\s*(?:'
        + "|".join(str(port) for port in sorted(GraphAnalyticsEngine.CRITICAL_PORTS))
        + r")\b"
    )
    _HONEYPOT_SIGS: Tuple[str, ...] = tuple(GraphAnalyticsEngine.HONEYPOT_SIGNATURES)

    def __init__(
        self,
        store: GraphStore,
        session_id: str,
        execution_session: Optional[Any] = None,
        *,
        settings: Optional[TelemetrySettings] = None,
    ) -> None:
        self.store = store
        self.session_id = session_id
        self.execution_session = execution_session
        self._settings = settings

    @staticmethod
    def _tokenize_objective(objective: Optional[str]) -> Tuple[str, ...]:
        if not objective:
            return ()
        return tuple(sorted(set(re.findall(r"[a-z0-9]{2,}", objective.lower()))))

    @staticmethod
    def _finding_identity(finding: BaseFinding) -> str:
        pik_str = json.dumps(finding.pik, sort_keys=True)
        return hashlib.sha256(f"{finding.schema_type}:{pik_str}".encode()).hexdigest()

    @classmethod
    def _score_finding_fields(
        cls,
        schema_type: str,
        data: Optional[Dict[str, Any]],
        status: str = "confirmed",
        objective_terms: Tuple[str, ...] = (),
        pik: Optional[Dict[str, Any]] = None,
    ) -> float:
        score = 10.0
        st = schema_type.lower()
        if "vulnerability" in st or "exploit" in st:
            score += 50.0
        elif "credential" in st:
            score += 80.0
        elif "service" in st:
            score += 20.0
        elif "host" in st:
            score += 15.0

        if isinstance(data, dict):
            sev = str(data.get("severity", "")).lower()
            if "crit" in sev:
                score += 60.0
            elif "high" in sev:
                score += 40.0
            elif "med" in sev:
                score += 20.0
            elif "low" in sev:
                score += 10.0

        score += cls._STATUS_CONFIDENCE_BONUS.get(status, 0.0)

        if objective_terms:
            haystack = (
                f"{st} {json.dumps(pik or {}, sort_keys=True).lower()} "
                f"{json.dumps(data or {}, sort_keys=True).lower()}"
            )
            score += sum(15.0 for term in objective_terms if term in haystack)

        return score

    @staticmethod
    def budget_findings(
        findings: List[BaseFinding],
        max_tokens: int = 4000,
        chars_per_token: float = 4.0,
        objective: Optional[str] = None,
    ) -> List[BaseFinding]:
        """Select top-k findings within `max_tokens` using bounded heap selection.

        Budget units: integer tokens (`max(1, int(len(finding.model_dump_json()) / chars_per_token))`).
        Ranking rule: utility score (schema type, severity, status confidence, objective
        relevance) descending, with deterministic tie-break on stable SHA-256 PIK identity.
        Repeated entries with the same identity are deduplicated, keeping the highest-ranked.
        """
        objective_terms = GraphTelemetryCompiler._tokenize_objective(objective)

        def _estimate_weight(f: BaseFinding) -> int:
            raw_len = len(f.model_dump_json())
            return max(1, int(raw_len / chars_per_token))

        def _estimate_utility(f: BaseFinding) -> float:
            return GraphTelemetryCompiler._score_finding_fields(
                schema_type=str(f.schema_type),
                data=f.data if isinstance(getattr(f, "data", None), dict) else None,
                status=str(getattr(f, "status", "confirmed") or "confirmed"),
                objective_terms=objective_terms,
                pik=f.pik if isinstance(getattr(f, "pik", None), dict) else None,
            )

        return top_k_budget(
            findings,
            max_tokens,
            _estimate_weight,
            _estimate_utility,
            identity_fn=GraphTelemetryCompiler._finding_identity,
        )

    @staticmethod
    def resolve_entity_variables(pik: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Extract investigation variables from primary identity key dictionary."""
        resolved: Dict[str, Any] = {}
        if pik:
            target = pik.get("ip") or pik.get("domain") or pik.get("host_ip")
            if target:
                resolved["TARGET"] = target
            if "port" in pik:
                resolved["PORT"] = pik["port"]
            if "service" in pik or "service_name" in pik:
                resolved["SERVICE"] = pik.get("service") or pik.get("service_name")
            if "protocol" in pik:
                resolved["PROTOCOL"] = pik["protocol"]
        return resolved

    async def compile_telemetry_snapshot(
        self,
        selected_entity_id: Optional[str] = None,
        max_tokens: Optional[int] = None,
        variable_resolver: Optional[Callable[[Optional[Dict[str, Any]]], Dict[str, Any]]] = None,
        objective: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compile a point-in-time snapshot, using the configured budget if omitted."""
        session_data = await self.store.get_session(self.session_id)
        if not session_data:
            raise ValueError(f"Session '{self.session_id}' not found.")

        if max_tokens is None:
            max_tokens = (self._settings or TelemetrySettings()).default_token_budget

        objective_terms = self._tokenize_objective(objective)
        resolver = variable_resolver or self.resolve_entity_variables

        selected_entity: Optional[BaseFinding] = None
        resolved_vars: Dict[str, Any] = {}
        stats: Dict[str, int] = {}
        total_active = 0
        total_edges = 0
        critical_count = 0
        budgeted: List[BaseFinding] = []

        async with self.store.get_read_conn() as db:
            try:
                async with db.execute("BEGIN"):
                    # 1. Entity counts and active node count in one aggregate scan
                    async with db.execute(
                        """
                        SELECT schema_type, status, COUNT(*)
                        FROM nodes
                        WHERE session_id = ?
                        GROUP BY schema_type, status
                        """,
                        (self.session_id,),
                    ) as cur:
                        count_rows = await cur.fetchall()

                    total_all = 0
                    for st, status, cnt in count_rows:
                        stats[st] = stats.get(st, 0) + cnt
                        total_all += cnt
                        if status not in (None, "stale"):
                            total_active += cnt
                    stats["total"] = total_all

                    # 2. Edge count
                    async with db.execute(
                        "SELECT COUNT(*) FROM edges WHERE session_id = ?",
                        (self.session_id,),
                    ) as cur:
                        edge_row = await cur.fetchone()
                        total_edges = int(edge_row[0]) if edge_row else 0

                    # 3. Resolve selected entity by primary key
                    if selected_entity_id:
                        async with db.execute(
                            """
                            SELECT schema_type, pik_json, data_json, status
                            FROM nodes
                            WHERE session_id = ? AND id = ?
                            """,
                            (self.session_id, selected_entity_id),
                        ) as cur:
                            sel_row = await cur.fetchone()
                        if sel_row:
                            sel_st, sel_pik_j, sel_data_j, sel_status = sel_row
                            pik = json.loads(sel_pik_j)
                            selected_entity = BaseFinding(
                                schema_type=sel_st,
                                pik=pik,
                                data=json.loads(sel_data_j),
                                status=sel_status or "confirmed",
                            )
                            resolved_vars = resolver(pik)

                    # 4. Stream active nodes through bounded top-k min-heap & critical-asset filter
                    if total_active > 0:
                        top_heap: List[Tuple[float, _ReverseStr, str, str, str, str]] = []
                        k_cap = max(0, max_tokens)
                        # Conservative lower-bound JSON overhead for BaseFinding is ~160 chars.
                        # Anything whose raw pik+data alone exceeds max_tokens * 8 chars cannot fit.
                        raw_char_cutoff = max_tokens * 8 if max_tokens > 0 else 0

                        non_service_critical = 0
                        candidate_critical_services: List[Tuple[str, str, str]] = []

                        has_objective = bool(objective_terms)
                        status_bonuses = self._STATUS_CONFIDENCE_BONUS
                        vuln_types = vocab.VULNERABILITIES
                        critical_ports = GraphAnalyticsEngine.CRITICAL_PORTS
                        critical_port_re = self._CRITICAL_PORT_RE
                        svc_type = vocab.SERVICE
                        st_lower_cache: Dict[str, str] = {}

                        async with db.execute(
                            """
                            SELECT id, schema_type, pik_json, data_json, status
                            FROM nodes
                            WHERE session_id = ? AND status IS NOT NULL AND status != 'stale'
                            """,
                            (self.session_id,),
                        ) as cur:
                            while rows := await cur.fetchmany(1024):
                                for node_id, st, pik_j, data_j, status in rows:
                                    status_val = status or "confirmed"
                                    st_lower = st_lower_cache.get(st)
                                    if st_lower is None:
                                        st_lower = st.lower()
                                        st_lower_cache[st] = st_lower

                                    # Fast critical-asset check
                                    if st == "credential.found":
                                        non_service_critical += 1
                                    elif st in vuln_types:
                                        if "critical" in data_j.lower() or "high" in data_j.lower():
                                            try:
                                                sev_u = str(
                                                    json.loads(data_j).get("severity", "")
                                                ).upper()
                                                if sev_u in ("CRITICAL", "HIGH"):
                                                    non_service_critical += 1
                                            except Exception:
                                                pass
                                    elif st == svc_type and critical_port_re.search(pik_j):
                                        try:
                                            port_val = json.loads(pik_j).get("port")
                                            if (
                                                port_val is not None
                                                and int(port_val) in critical_ports
                                            ):
                                                candidate_critical_services.append(
                                                    (node_id, pik_j, data_j)
                                                )
                                        except (ValueError, TypeError):
                                            pass

                                    if k_cap <= 0 or (len(pik_j) + len(data_j) > raw_char_cutoff):
                                        continue

                                    # Score without full json.loads unless severity/objective requires it
                                    score = 10.0
                                    if "vulnerability" in st_lower or "exploit" in st_lower:
                                        score += 50.0
                                    elif "credential" in st_lower:
                                        score += 80.0
                                    elif "service" in st_lower:
                                        score += 20.0
                                    elif "host" in st_lower:
                                        score += 15.0

                                    parsed_data: Optional[Dict[str, Any]] = None
                                    if (
                                        "severity" in data_j
                                        or "SEVERITY" in data_j
                                        or "Severity" in data_j
                                    ):
                                        try:
                                            parsed_data = json.loads(data_j)
                                        except Exception:
                                            parsed_data = None
                                        if isinstance(parsed_data, dict):
                                            sev = str(parsed_data.get("severity", "")).lower()
                                            if "crit" in sev:
                                                score += 60.0
                                            elif "high" in sev:
                                                score += 40.0
                                            elif "med" in sev:
                                                score += 20.0
                                            elif "low" in sev:
                                                score += 10.0

                                    score += status_bonuses.get(status_val, 0.0)

                                    if has_objective:
                                        if "\\u" in pik_j or "\\u" in data_j:
                                            try:
                                                pik_obj = json.loads(pik_j)
                                                data_obj = (
                                                    parsed_data
                                                    if parsed_data is not None
                                                    else json.loads(data_j)
                                                )
                                                hay = (
                                                    f"{st_lower} {json.dumps(pik_obj, sort_keys=True).lower()} "
                                                    f"{json.dumps(data_obj, sort_keys=True).lower()}"
                                                )
                                            except Exception:
                                                hay = f"{st_lower} {pik_j.lower()} {data_j.lower()}"
                                        else:
                                            hay = f"{st_lower} {pik_j.lower()} {data_j.lower()}"
                                        score += sum(
                                            15.0 for term in objective_terms if term in hay
                                        )

                                    if len(top_heap) < k_cap:
                                        heapq.heappush(
                                            top_heap,
                                            (
                                                score,
                                                _ReverseStr(node_id),
                                                st,
                                                pik_j,
                                                data_j,
                                                status_val,
                                            ),
                                        )
                                    else:
                                        worst = top_heap[0]
                                        if score > worst[0] or (
                                            score == worst[0] and node_id < worst[1].value
                                        ):
                                            heapq.heapreplace(
                                                top_heap,
                                                (
                                                    score,
                                                    _ReverseStr(node_id),
                                                    st,
                                                    pik_j,
                                                    data_j,
                                                    status_val,
                                                ),
                                            )

                        # Resolve critical_count excluding honeypots
                        critical_count = non_service_critical
                        if candidate_critical_services:
                            honeypot_hosts = set()
                            service_rels = tuple(sorted(vocab.SERVICE_RELATIONS))
                            placeholders = ",".join("?" for _ in service_rels)
                            async with db.execute(
                                f"""
                                SELECT source_id
                                FROM edges
                                WHERE session_id = ?
                                  AND relation_type IN ({placeholders})
                                GROUP BY source_id
                                HAVING COUNT(DISTINCT target_id) >= 100
                                """,
                                (self.session_id, *service_rels),
                            ) as hp_cur:
                                for hp_row in await hp_cur.fetchall():
                                    honeypot_hosts.add(hp_row[0])

                            honeypot_service_ids = set()
                            if honeypot_hosts:
                                cand_ids = [svc_id for svc_id, _, _ in candidate_critical_services]
                                hp_ph = ",".join("?" for _ in honeypot_hosts)
                                if len(cand_ids) <= 500 and len(honeypot_hosts) <= 200:
                                    cand_ph = ",".join("?" for _ in cand_ids)
                                    sql = f"""
                                        SELECT target_id
                                        FROM edges
                                        WHERE session_id = ?
                                          AND relation_type IN ({placeholders})
                                          AND source_id IN ({hp_ph})
                                          AND target_id IN ({cand_ph})
                                    """
                                    params: Tuple[Any, ...] = (
                                        self.session_id,
                                        *service_rels,
                                        *honeypot_hosts,
                                        *cand_ids,
                                    )
                                elif len(honeypot_hosts) <= 500:
                                    sql = f"""
                                        SELECT target_id
                                        FROM edges
                                        WHERE session_id = ?
                                          AND relation_type IN ({placeholders})
                                          AND source_id IN ({hp_ph})
                                    """
                                    params = (self.session_id, *service_rels, *honeypot_hosts)
                                else:
                                    sql = f"""
                                        SELECT source_id, target_id
                                        FROM edges
                                        WHERE session_id = ?
                                          AND relation_type IN ({placeholders})
                                    """
                                    params = (self.session_id, *service_rels)

                                async with db.execute(sql, params) as tgt_cur:
                                    for tgt_row in await tgt_cur.fetchall():
                                        if len(tgt_row) == 2:
                                            if tgt_row[0] in honeypot_hosts:
                                                honeypot_service_ids.add(tgt_row[1])
                                        else:
                                            honeypot_service_ids.add(tgt_row[0])

                            sigs = self._HONEYPOT_SIGS
                            for svc_id, pik_j, data_j in candidate_critical_services:
                                if svc_id in honeypot_service_ids:
                                    continue
                                combined = f"{data_j} {pik_j}".lower()
                                if any(sig in combined for sig in sigs):
                                    continue
                                critical_count += 1

                        # Materialize & pack only top-ranked candidates within exact token budget
                        if top_heap and max_tokens > 0:
                            ranked = sorted(top_heap, key=lambda item: (-item[0], item[1].value))
                            used_tokens = 0
                            for _, _, st, pik_j, data_j, status_val in ranked:
                                try:
                                    finding = BaseFinding(
                                        schema_type=st,
                                        pik=json.loads(pik_j),
                                        data=json.loads(data_j),
                                        status=cast(
                                            Literal["proposed", "confirmed", "flapping", "stale"],
                                            status_val,
                                        ),
                                    )
                                except Exception:
                                    continue
                                weight = max(1, int(len(finding.model_dump_json()) / 4.0))
                                if used_tokens + weight <= max_tokens:
                                    budgeted.append(finding)
                                    used_tokens += weight
                                    if used_tokens == max_tokens:
                                        break
            finally:
                await db.rollback()

        # 2.5 Offline Vector RAG Retrieval for Objective
        rag_findings = []
        if objective and hasattr(self.store, "semantic_search"):
            try:
                rag_findings = await self.store.semantic_search(
                    session_id=self.session_id,
                    query=objective,
                    limit=5,
                )
            except Exception:
                rag_findings = []

        # 4. Resolve active jobs from supervisor if attached
        active_jobs = []
        if self.execution_session and hasattr(self.execution_session, "get_active_jobs"):
            for job in self.execution_session.get_active_jobs():
                if str(getattr(job, "session_id", "")) == self.session_id:
                    active_jobs.append(job.to_dict() if hasattr(job, "to_dict") else vars(job))

        return {
            "session_id": self.session_id,
            "session_name": session_data.get("name", "Default"),
            "selected_entity": (
                selected_entity.model_dump(mode="json") if selected_entity else None
            ),
            "resolved_vars": resolved_vars,
            "entity_counts": stats,
            "budgeted_findings": [f.model_dump(mode="json") for f in budgeted],
            "rag_findings": rag_findings,
            "active_jobs": active_jobs,
            "graph_summary": {
                "total_nodes": total_active,
                "total_edges": total_edges,
                "critical_assets": critical_count,
            },
        }

    async def compute_graph_diff(
        self,
        baseline_timestamp: Optional[Union[float, str, datetime]] = None,
        action_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compute the set-theoretic graph delta: Δ = S_(t+1) \\ S_t.

        Can be queried by exact `action_id` (action-scoped diff) or `baseline_timestamp`.
        """
        decay_info = None
        if not await self.store.is_session_closed(self.session_id):
            try:
                decay_info = await self.store.reconcile_state_decay(self.session_id)
            except SessionSealedError:
                # The write guard rejected reconciliation after the session was sealed.
                pass

        reconciled_transitions = decay_info.get("transitions", []) if decay_info is not None else []
        transition_nodes: Dict[str, Dict[str, Any]] = {}
        added_nodes: List[Dict[str, Any]] = []
        updated_nodes: List[Dict[str, Any]] = []
        added_edges: List[Dict[str, Any]] = []

        async with self.store.read_snapshot() as db:
            status_counts: Dict[str, int] = {}
            async with db.execute(
                "SELECT status, COUNT(*) FROM nodes WHERE session_id = ? GROUP BY status",
                (self.session_id,),
            ) as cur:
                for st, cnt in await cur.fetchall():
                    key = st or "confirmed"
                    status_counts[key] = status_counts.get(key, 0) + int(cnt)
            status_breakdown = {
                "confirmed": status_counts.get("confirmed", 0),
                "flapping": status_counts.get("flapping", 0),
                "stale": status_counts.get("stale", 0),
            }

            if reconciled_transitions:
                t_ids = [t["id"] for t in reconciled_transitions]
                for idx in range(0, len(t_ids), 500):
                    chunk = t_ids[idx : idx + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    async with db.execute(
                        f"SELECT id, schema_type, pik_json, data_json, status FROM nodes WHERE session_id = ? AND id IN ({placeholders})",
                        (self.session_id, *chunk),
                    ) as cur:
                        for nid, schema_type, pik_json, data_json, status in await cur.fetchall():
                            transition_nodes[nid] = {
                                "id": nid,
                                "schema_type": schema_type,
                                "pik_json": pik_json,
                                "data_json": data_json,
                                "status": status,
                            }

            # A finding can be re-observed between reconciliation and the graph read.
            transitions = [
                t
                for t in reconciled_transitions
                if transition_nodes.get(t["id"], {}).get("status") == t["to"]
            ]
            transition_map = {t["id"]: t for t in transitions}

            if action_id:
                async with db.execute(
                    """SELECT id, schema_type, pik_json, data_json, status, created_action_id
                       FROM nodes
                       WHERE session_id = ? AND action_id = ?""",
                    (self.session_id, action_id),
                ) as cur:
                    for (
                        nid,
                        schema_type,
                        pik_json,
                        data_json,
                        status,
                        created_aid,
                    ) in await cur.fetchall():
                        node_item: Dict[str, Any] = {
                            "id": nid,
                            "schema_type": schema_type,
                            "pik": json.loads(pik_json),
                            "data": self.store.decode_node_data(schema_type, data_json),
                            "status": status or "confirmed",
                        }
                        if nid in transition_map:
                            t = transition_map[nid]
                            node_item["new_attributes"] = {"status": t["to"]}
                            node_item["previous_attributes"] = {"status": t["from"]}
                        if created_aid == action_id:
                            added_nodes.append(node_item)
                        else:
                            updated_nodes.append(node_item)

                async with db.execute(
                    """SELECT session_id, source_id, target_id, relation_type
                       FROM edges
                       WHERE session_id = ? AND action_id = ?""",
                    (self.session_id, action_id),
                ) as cur:
                    for sess_id, src_id, tgt_id, rel_type in await cur.fetchall():
                        added_edges.append(
                            {
                                "session_id": sess_id or self.session_id,
                                "source_id": src_id,
                                "target_id": tgt_id,
                                "relation_type": rel_type or "relates_to",
                            }
                        )
            elif baseline_timestamp is not None:
                baseline_ts = _parse_timestamp(baseline_timestamp)
                baseline_sqlite = datetime.fromtimestamp(baseline_ts, tz=timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                async with db.execute(
                    """SELECT id, schema_type, pik_json, data_json, status, created_at, updated_at
                       FROM nodes
                       WHERE session_id = ? AND updated_at >= ?""",
                    (self.session_id, baseline_sqlite),
                ) as cur:
                    for (
                        nid,
                        schema_type,
                        pik_json,
                        data_json,
                        status,
                        created_raw,
                        updated_raw,
                    ) in await cur.fetchall():
                        created_at = _parse_timestamp(created_raw)
                        updated_at = _parse_timestamp(updated_raw)
                        if created_at <= baseline_ts and updated_at <= baseline_ts:
                            continue
                        node_item = {
                            "id": nid,
                            "schema_type": schema_type,
                            "pik": json.loads(pik_json),
                            "data": self.store.decode_node_data(schema_type, data_json),
                            "status": status or "confirmed",
                        }
                        if nid in transition_map:
                            t = transition_map[nid]
                            node_item["new_attributes"] = {"status": t["to"]}
                            node_item["previous_attributes"] = {"status": t["from"]}
                        if created_at > baseline_ts:
                            added_nodes.append(node_item)
                        elif updated_at > baseline_ts:
                            updated_nodes.append(node_item)

                async with db.execute(
                    """SELECT session_id, source_id, target_id, relation_type, created_at, updated_at
                       FROM edges
                       WHERE session_id = ? AND COALESCE(created_at, updated_at) >= ?""",
                    (self.session_id, baseline_sqlite),
                ) as cur:
                    for (
                        sess_id,
                        src_id,
                        tgt_id,
                        rel_type,
                        created_raw,
                        updated_raw,
                    ) in await cur.fetchall():
                        edge_ts = _parse_timestamp(created_raw or updated_raw)
                        if edge_ts > baseline_ts:
                            added_edges.append(
                                {
                                    "session_id": sess_id or self.session_id,
                                    "source_id": src_id,
                                    "target_id": tgt_id,
                                    "relation_type": rel_type or "relates_to",
                                }
                            )

            anchored_migrations = await IdentityAnchoringEngine.get_anchored_migrations(
                db, self.session_id, action_id=action_id
            )

        # Include nodes that underwent state transitions during this diff run
        seen_ids = {n["id"] for n in added_nodes} | {n["id"] for n in updated_nodes}
        for t in transitions:
            nid = t["id"]
            if nid not in seen_ids:
                n = transition_nodes[nid]
                updated_nodes.append(
                    {
                        "id": nid,
                        "schema_type": n["schema_type"],
                        "pik": json.loads(n["pik_json"]),
                        "data": self.store.decode_node_data(n["schema_type"], n["data_json"]),
                        "status": t["to"],
                        "new_attributes": {"status": t["to"]},
                        "previous_attributes": {"status": t["from"]},
                    }
                )
                seen_ids.add(nid)

        total_delta_count = (
            len(added_nodes) + len(updated_nodes) + len(added_edges) + len(anchored_migrations)
        )
        return {
            "session_id": self.session_id,
            "action_id": action_id,
            "baseline_timestamp": baseline_timestamp,
            "added_nodes": added_nodes,
            "updated_nodes": updated_nodes,
            "added_edges": added_edges,
            "status_breakdown": status_breakdown,
            "anchored_migrations": anchored_migrations,
            "total_delta_count": total_delta_count,
            "tokens_consumed": 0,
        }
