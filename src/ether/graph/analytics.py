"""Attack path analysis, blast radius calculation, and graph intelligence for Ether."""

import json
from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

from ether.graph.query import MAX_QUERY_LIMIT, query_nodes_projected, query_session_edges
from ether.schemas import vocabulary as vocab


class GraphAnalyticsEngine:
    """In-memory directed graph intelligence engine for security operations.

    Provides deterministic attack path computation (BFS shortest path),
    blast-radius calculations (transitive descendant reachability), and
    crown-jewel critical asset identification across session findings.
    """

    CRITICAL_PORTS: Set[int] = {
        21,  # FTP
        22,  # SSH
        23,  # Telnet
        88,  # Kerberos
        389,  # LDAP
        445,  # SMB / Active Directory
        636,  # LDAPS
        1433,  # MS-SQL
        1521,  # Oracle DB
        3306,  # MySQL
        3389,  # RDP
        5432,  # PostgreSQL
        5985,  # WinRM HTTP
        5986,  # WinRM HTTPS
        6379,  # Redis
        8443,  # HTTPS Admin
        9200,  # Elasticsearch
        27017,  # MongoDB
    }

    def __init__(self, nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]]):
        self.nodes_by_id: Dict[str, Dict[str, Any]] = {n["id"]: n for n in nodes}
        self.edges = edges

        # Adjacency lists: source_id -> list of (target_id, relation_type)
        self._adj: Dict[str, List[Tuple[str, str]]] = {n_id: [] for n_id in self.nodes_by_id}
        # Reverse adjacency: target_id -> list of (source_id, relation_type)
        self._rev_adj: Dict[str, List[Tuple[str, str]]] = {n_id: [] for n_id in self.nodes_by_id}

        for edge in edges:
            src = edge.get("source_id")
            tgt = edge.get("target_id")
            rel = edge.get("relation_type", "related_to")
            if src in self._adj and tgt in self.nodes_by_id:
                self._adj[src].append((tgt, rel))
            if tgt in self._rev_adj and src in self.nodes_by_id:
                self._rev_adj[tgt].append((src, rel))

    def find_shortest_attack_path(
        self, source_id: str, target_id: str
    ) -> Optional[List[Dict[str, Any]]]:
        """Compute the shortest directed attack path between two entities via BFS.

        Returns an ordered list of node dictionaries representing the path from
        source to target, or None if no directed path exists.
        """
        if source_id not in self.nodes_by_id or target_id not in self.nodes_by_id:
            return None

        if source_id == target_id:
            return [self.nodes_by_id[source_id]]

        queue: deque[Tuple[str, List[str]]] = deque([(source_id, [source_id])])
        visited: Set[str] = {source_id}

        while queue:
            curr, path = queue.popleft()

            for neighbor, _ in self._adj.get(curr, []):
                if neighbor == target_id:
                    full_path = path + [neighbor]
                    return [self.nodes_by_id[nid] for nid in full_path]

                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))

        return None

    def calculate_blast_radius(self, compromised_node_id: str, max_depth: int = 10) -> Set[str]:
        """Compute the compromise blast radius (all transitively reachable nodes).

        Traverses both outgoing relationships and bi-directional associations
        to determine everything an attacker can pivot to or affect from this asset.
        """
        if compromised_node_id not in self.nodes_by_id:
            return set()

        reachable: Set[str] = set()
        queue: deque[Tuple[str, int]] = deque([(compromised_node_id, 0)])
        visited: Set[str] = {compromised_node_id}

        while queue:
            curr, depth = queue.popleft()
            if depth >= max_depth:
                continue

            # Check forward links
            for neighbor, _ in self._adj.get(curr, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    reachable.add(neighbor)
                    queue.append((neighbor, depth + 1))

            # Also consider services on the same host (reverse links for running_on)
            for parent, _rel in self._rev_adj.get(curr, []):
                if parent not in visited:
                    visited.add(parent)
                    reachable.add(parent)
                    queue.append((parent, depth + 1))

        return reachable

    def identify_critical_assets(self, exclude_honeypots: bool = True) -> List[Dict[str, Any]]:
        """Identify high-value crown-jewel assets from graph intelligence.

        Flags:
        - Compromised credentials (`credential.found`)
        - High / Critical vulnerabilities (`vulnerability.found`, `web.vulnerability`)
        - Database, management, or authentication services (`network.service`)
        """
        critical_assets: List[Dict[str, Any]] = []

        honeypot_ids = set()
        if exclude_honeypots:
            deception = self.evaluate_deception()
            for nid, dec in deception.items():
                if dec.get("is_honeypot"):
                    honeypot_ids.add(nid)

        for node in self.nodes_by_id.values():
            if node.get("id") in honeypot_ids:
                continue

            schema = node.get("schema_type", "")
            data_raw = node.get("data_json", "{}")
            pik_raw = node.get("pik_json", "{}")

            try:
                data = json.loads(data_raw) if isinstance(data_raw, str) else data_raw
            except Exception:
                data = {}

            try:
                pik = json.loads(pik_raw) if isinstance(pik_raw, str) else pik_raw
            except Exception:
                pik = {}

            # 1. Credentials are high-value
            if schema == "credential.found":
                critical_assets.append(node)
                continue

            # 2. Critical or High Vulnerabilities
            if schema in vocab.VULNERABILITIES:
                severity = str(data.get("severity", "")).upper()
                if severity in ("CRITICAL", "HIGH"):
                    critical_assets.append(node)
                    continue

            # 3. High-impact services (Databases, SSH, SMB, RDP)
            if schema == vocab.SERVICE:
                port = pik.get("port")
                if port is not None:
                    try:
                        if int(port) in self.CRITICAL_PORTS:
                            critical_assets.append(node)
                            continue
                    except (ValueError, TypeError):
                        pass

        return critical_assets

    def find_all_attack_paths_to_critical(
        self, perimeter_types: Optional[Set[str]] = None
    ) -> Dict[str, List[List[Dict[str, Any]]]]:
        """Map shortest attack paths from all perimeter entrypoints to critical assets.

        Returns a dictionary mapping critical asset node IDs to lists of paths.
        """
        if perimeter_types is None:
            perimeter_types = {"dns.record", vocab.ENDPOINT, vocab.HOST}

        critical_assets = self.identify_critical_assets()
        entrypoints = [
            n for n in self.nodes_by_id.values() if n.get("schema_type") in perimeter_types
        ]

        results: Dict[str, List[List[Dict[str, Any]]]] = {}

        for asset in critical_assets:
            target_id = asset["id"]
            paths_for_asset = []

            for ep in entrypoints:
                source_id = ep["id"]
                if source_id == target_id:
                    continue
                path = self.find_shortest_attack_path(source_id, target_id)
                if path:
                    paths_for_asset.append(path)

            if paths_for_asset:
                results[target_id] = paths_for_asset

        return results

    def calculate_betweenness_centrality(self) -> Dict[str, float]:
        """Compute betweenness centrality for all nodes using Brandes' algorithm.

        Time complexity: O(V * E). Identifies critical pivot nodes, dual-homed gateways,
        and choke points across the session entity topology.
        """
        nodes = list(self.nodes_by_id.keys())
        cb: Dict[str, float] = {v: 0.0 for v in nodes}

        for s in nodes:
            stack: List[str] = []
            predecessors: Dict[str, List[str]] = {w: [] for w in nodes}
            sigma: Dict[str, float] = {w: 0.0 for w in nodes}
            sigma[s] = 1.0
            dist: Dict[str, int] = {w: -1 for w in nodes}
            dist[s] = 0

            q: deque[str] = deque([s])
            while q:
                v = q.popleft()
                stack.append(v)
                v_dist = dist[v]
                v_sigma = sigma[v]

                for w, _ in self._adj.get(v, []):
                    # Path discovery
                    if dist[w] < 0:
                        dist[w] = v_dist + 1
                        q.append(w)
                    # Path counting
                    if dist[w] == v_dist + 1:
                        sigma[w] += v_sigma
                        predecessors[w].append(v)

            delta: Dict[str, float] = {w: 0.0 for w in nodes}
            # Accumulation: back-propagate dependencies
            while stack:
                w = stack.pop()
                coeff = (1.0 + delta[w]) / sigma[w]
                for v in predecessors[w]:
                    delta[v] += sigma[v] * coeff
                if w != s:
                    cb[w] += delta[w]

        # For directed graph, normalize by (N-1)(N-2) if N > 2
        n = len(nodes)
        if n > 2:
            scale = 1.0 / ((n - 1) * (n - 2))
            for v in cb:
                cb[v] *= scale

        return cb

    def find_strongly_connected_components(self) -> List[List[str]]:
        """Identify strongly connected components (SCC) in O(V + E) using Tarjan's algorithm."""
        index = 0
        indices: Dict[str, int] = {}
        lowlinks: Dict[str, int] = {}
        on_stack: Set[str] = set()
        stack: List[str] = []
        sccs: List[List[str]] = []

        def _strongconnect(v: str) -> None:
            nonlocal index
            indices[v] = index
            lowlinks[v] = index
            index += 1
            stack.append(v)
            on_stack.add(v)

            for w, _ in self._adj.get(v, []):
                if w not in indices:
                    _strongconnect(w)
                    lowlinks[v] = min(lowlinks[v], lowlinks[w])
                elif w in on_stack:
                    lowlinks[v] = min(lowlinks[v], indices[w])

            if lowlinks[v] == indices[v]:
                scc = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    scc.append(w)
                    if w == v:
                        break
                sccs.append(scc)

        for node_id in self.nodes_by_id:
            if node_id not in indices:
                _strongconnect(node_id)

        return sccs

    def compute_transitive_closure(self) -> Dict[str, Set[str]]:
        """Compute the full transitive reachability closure matrix for all nodes in the graph."""
        reachability: Dict[str, Set[str]] = {}
        for node_id in self.nodes_by_id:
            visited: Set[str] = set()
            q: deque[str] = deque([node_id])
            while q:
                curr = q.popleft()
                for neighbor, _ in self._adj.get(curr, []):
                    if neighbor not in visited and neighbor != node_id:
                        visited.add(neighbor)
                        q.append(neighbor)
            reachability[node_id] = visited
        return reachability

    HONEYPOT_SIGNATURES: List[str] = [
        "cowrie",
        "kippo",
        "dionaea",
        "conpot",
        "glastopf",
        "honeyd",
        "artillery",
        "snort",
        "honeypot",
        "ssh-2.0-cowrie",
    ]

    def compute_bayesian_beliefs(self) -> List[Dict[str, Any]]:
        """Compute and return Bayesian beliefs for all nodes as a list."""
        return [{"node_id": k, **v} for k, v in self.evaluate_deception().items()]

    def evaluate_deception(self) -> Dict[str, Dict[str, Any]]:
        """Evaluate finding legitimacy confidence and detect honeypots/deception.

        Returns a dictionary mapping node_id to:
            {
                "confidence": float (0.0 to 1.0),
                "is_honeypot": bool,
                "is_tarpit": bool,
                "indicators": List[str],
            }
        """
        results: Dict[str, Dict[str, Any]] = {}

        # Prefer stored edges. Index hosts once for older rows without relations.
        services_by_host: Dict[str, Set[str]] = {}
        hosts_by_service: Dict[str, Set[str]] = {}

        def connect(host: str, service: str) -> None:
            services_by_host.setdefault(host, set()).add(service)
            hosts_by_service.setdefault(service, set()).add(host)

        for edge in self.edges:
            if edge.get("relation_type") in vocab.SERVICE_RELATIONS:
                src, tgt = edge.get("source_id"), edge.get("target_id")
                if (
                    src
                    and tgt
                    and self.nodes_by_id.get(tgt, {}).get("schema_type") == vocab.SERVICE
                ):
                    connect(src, tgt)

        def _address(row: Dict[str, Any], key: str) -> Optional[str]:
            return self._extract_node_address(row, key)

        hosts_by_ip: Dict[str, Set[str]] = {}
        for node_id, node in self.nodes_by_id.items():
            if node.get("schema_type") == vocab.HOST and (ip := _address(node, "ip")):
                hosts_by_ip.setdefault(ip, set()).add(node_id)
        for node_id, node in self.nodes_by_id.items():
            if node.get("schema_type") == vocab.SERVICE and node_id not in hosts_by_service:
                if ip := _address(node, "host_ip"):
                    for host in hosts_by_ip.get(ip, set()):
                        connect(host, node_id)

        # 2. Evaluate each node
        for node_id, node in self.nodes_by_id.items():
            results[node_id] = self._evaluate_node_deception(
                node_id=node_id,
                node=node,
                services_by_host=services_by_host,
                hosts_by_service=hosts_by_service,
                incoming_edge_count=len(self._rev_adj.get(node_id, [])),
            )

        return results

    @staticmethod
    def _extract_node_address(row: Dict[str, Any], key: str) -> Optional[str]:
        """Extract a non-empty string address field from parsed or JSON-encoded data/pik."""
        for field in ("data", "pik"):
            value = row.get(field, row.get(field + "_json"))
            if isinstance(value, str):
                try:
                    value = json.loads(value)
                except ValueError:
                    continue
            if isinstance(value, dict) and isinstance(value.get(key), str) and value[key]:
                return str(value[key])
        return None

    @classmethod
    def _evaluate_node_deception(
        cls,
        *,
        node_id: str,
        node: Dict[str, Any],
        services_by_host: Dict[str, Set[str]],
        hosts_by_service: Dict[str, Set[str]],
        incoming_edge_count: int,
    ) -> Dict[str, Any]:
        """Evaluate deception and confidence indicators for a single projected node."""
        schema_type = node.get("schema_type", "")
        data_raw = node.get("data") if "data" in node else node.get("data_json", "{}")
        try:
            data = json.loads(data_raw) if isinstance(data_raw, str) else (data_raw or {})
        except Exception:
            data = {}

        indicators: List[str] = []
        is_honeypot = False
        is_tarpit = False
        base_confidence = 0.85

        # Factor A: Check for host-level open port sprawl (Honeypot / Port Reflector)
        if schema_type == vocab.HOST:
            service_count = len(services_by_host.get(node_id, set()))
            if service_count >= 100:
                is_honeypot = True
                indicators.append(f"excessive_open_ports:{service_count}")
                base_confidence = 0.05 if service_count >= 500 else 0.20

        elif schema_type == vocab.SERVICE:
            parent_hosts = hosts_by_service.get(node_id)
            if parent_hosts:
                parent_svc_count = max(len(services_by_host[h]) for h in parent_hosts)
                if parent_svc_count >= 100:
                    is_honeypot = True
                    indicators.append(f"parent_host_port_sprawl:{parent_svc_count}")
                    base_confidence = 0.05 if parent_svc_count >= 500 else 0.20

            # Factor B: Banner signature matching
            pik_raw = node.get("pik") if "pik" in node else node.get("pik_json", "{}")
            try:
                pik_dict = json.loads(pik_raw) if isinstance(pik_raw, str) else (pik_raw or {})
            except Exception:
                pik_dict = {}
            data_str = (json.dumps(data) + " " + json.dumps(pik_dict)).lower()
            for sig in cls.HONEYPOT_SIGNATURES:
                if sig in data_str:
                    is_honeypot = True
                    indicators.append(f"honeypot_signature:{sig}")
                    base_confidence = min(base_confidence, 0.15)
                    break

            # Factor B.2: Tarpit timing anomalies on service
            latency = data.get("latency_sec") or data.get("duration") or data.get("connect_time")
            try:
                lat_val = float(latency) if latency is not None else 0.0
            except (ValueError, TypeError):
                lat_val = 0.0
            if lat_val >= 15.0 or data.get("is_tarpit") or "tarpit" in data_str:
                is_tarpit = True
                indicators.append("inline_delay_tarpit")
                base_confidence = min(base_confidence, 0.10)

            # Factor C: Cross-tool corroboration
            obs_count = node.get("observation_count", 1)
            if obs_count > 1 or incoming_edge_count >= 2:
                if not is_honeypot:
                    base_confidence = min(1.0, base_confidence + 0.10)
                    indicators.append("multi_tool_corroborated")
            else:
                if not is_honeypot:
                    base_confidence = 0.70

        # Check for tarpit indicator if present in data
        if data.get("is_tarpit"):
            is_tarpit = True
            indicators.append("inline_delay_tarpit")
            base_confidence = 0.10

        return {
            "confidence": round(base_confidence, 2),
            "is_honeypot": is_honeypot,
            "is_tarpit": is_tarpit,
            "indicators": indicators,
        }

    @classmethod
    async def evaluate_and_persist(
        cls,
        store: Any,
        session_id: str,
        *,
        page_size: int = MAX_QUERY_LIMIT,
    ) -> List[Dict[str, Any]]:
        """Evaluate deception via bounded paginated SQL queries and persist into node_beliefs."""
        decode_data = getattr(store, "decode_node_data", None)
        services_by_host: Dict[str, Set[str]] = {}
        hosts_by_service: Dict[str, Set[str]] = {}
        all_node_ids: Set[str] = set()
        service_ids: Set[str] = set()
        hosts_by_ip: Dict[str, Set[str]] = {}
        service_host_ips: Dict[str, str] = {}
        incoming_counts: Dict[str, int] = {}

        def connect(host: str, service: str) -> None:
            services_by_host.setdefault(host, set()).add(service)
            hosts_by_service.setdefault(service, set()).add(host)

        belief_rows: List[Dict[str, Any]] = []

        async with store.read_snapshot() as db:
            # Pass 1: Bounded paginated node scan for topology/IP fallback indices.
            offset = 0
            while True:
                node_page = await query_nodes_projected(
                    db,
                    session_id=session_id,
                    projection=("id", "schema_type", "pik", "data"),
                    order_by=(("id", "ASC"),),
                    limit=page_size,
                    offset=offset,
                    include_stale=True,
                    decode_data=decode_data,
                )
                for node in node_page:
                    nid = node["id"]
                    all_node_ids.add(nid)
                    schema_type = node.get("schema_type", "")
                    if schema_type == vocab.HOST:
                        if ip := cls._extract_node_address(node, "ip"):
                            hosts_by_ip.setdefault(ip, set()).add(nid)
                    elif schema_type == vocab.SERVICE:
                        service_ids.add(nid)
                        if host_ip := cls._extract_node_address(node, "host_ip"):
                            service_host_ips[nid] = host_ip
                if len(node_page) < page_size:
                    break
                offset += len(node_page)

            # Pass 2: Bounded paginated edge scan for service relations and corroboration counts.
            offset = 0
            while True:
                edge_page = await query_session_edges(
                    db,
                    session_id=session_id,
                    limit=page_size,
                    offset=offset,
                )
                for edge in edge_page:
                    src = edge.get("source_id")
                    tgt = edge.get("target_id")
                    if (
                        edge.get("relation_type") in vocab.SERVICE_RELATIONS
                        and src
                        and tgt in service_ids
                    ):
                        connect(src, tgt)
                    if tgt in service_ids and src in all_node_ids:
                        incoming_counts[tgt] = incoming_counts.get(tgt, 0) + 1
                if len(edge_page) < page_size:
                    break
                offset += len(edge_page)

            for svc_id, host_ip in service_host_ips.items():
                if svc_id not in hosts_by_service:
                    for host_id in hosts_by_ip.get(host_ip, set()):
                        connect(host_id, svc_id)

            # Pass 3: Bounded paginated node evaluation.
            offset = 0
            while True:
                eval_page = await query_nodes_projected(
                    db,
                    session_id=session_id,
                    projection=("id", "schema_type", "pik", "data", "observation_count"),
                    order_by=(("id", "ASC"),),
                    limit=page_size,
                    offset=offset,
                    include_stale=True,
                    decode_data=decode_data,
                )
                for node in eval_page:
                    nid = node["id"]
                    b = cls._evaluate_node_deception(
                        node_id=nid,
                        node=node,
                        services_by_host=services_by_host,
                        hosts_by_service=hosts_by_service,
                        incoming_edge_count=incoming_counts.get(nid, 0),
                    )
                    belief_rows.append(
                        {
                            "node_id": nid,
                            "confidence": b["confidence"],
                            "is_honeypot": 1 if b["is_honeypot"] else 0,
                            "is_tarpit": 1 if b["is_tarpit"] else 0,
                            "indicators": b["indicators"],
                        }
                    )
                if len(eval_page) < page_size:
                    break
                offset += len(eval_page)

        for idx in range(0, len(belief_rows), page_size):
            await store.upsert_node_beliefs_batch(session_id, belief_rows[idx : idx + page_size])

        return await store.list_node_beliefs(session_id)

    def to_networkx(self) -> Optional[Any]:
        """Convert in-memory graph to a networkx.DiGraph instance if networkx is available."""
        try:
            import networkx as nx

            g = nx.DiGraph()
            for n_id, n in self.nodes_by_id.items():
                g.add_node(n_id, **n)
            for edge in self.edges:
                g.add_edge(
                    edge["source_id"],
                    edge["target_id"],
                    relation_type=edge.get("relation_type", "related_to"),
                )
            return g
        except ImportError:
            return None
