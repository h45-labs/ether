"""Unit tests for local FTS5 keyword search, scoped ranked retrieval, privacy, and degradation (#41)."""

from __future__ import annotations

import statistics
import time
from unittest import mock

import pytest

from ether.graph.crypto import CryptoEngine
from ether.graph.store import GraphStore
from ether.schemas.credential import CredentialFound
from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.vulnerability import VulnerabilityFound
from ether.schemas.web import WebEndpoint


@pytest.mark.asyncio
@pytest.mark.fast
async def test_fts5_keyword_search_ranking_and_special_characters() -> None:
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, sid = await store.get_or_create_default_session()

        f_host = NetworkHost.create(ip="10.20.30.40", hostname="edge-nginx.internal", os="Ubuntu")
        f_svc = NetworkService.create(
            host_ip="10.20.30.40",
            port=443,
            protocol="tcp",
            service_name="https",
            product="nginx",
            version="1.24.0",
        )
        f_vuln = VulnerabilityFound.create(
            host_ip="10.20.30.40",
            vuln_id="CVE-2023-44487",
            title="Nginx HTTP/2 Rapid Reset",
            severity="high",
            cve_id="CVE-2023-44487",
            description="nginx reverse proxy denial of service",
            port=443,
        )
        nid_host = await store.upsert_finding(sid, f_host)
        nid_svc = await store.upsert_finding(sid, f_svc)
        nid_vuln = await store.upsert_finding(sid, f_vuln)

        # Multi-term query: nginx + reverse + proxy ranks f_vuln highest
        res_multi = await store.keyword_search(sid, "nginx reverse proxy", limit=10)
        assert len(res_multi) == 3
        assert res_multi[0]["id"] == nid_vuln
        assert res_multi[0]["match_type"] == "keyword"
        assert res_multi[0]["authoritative"] is False

        # IP and CVE exact token search
        res_ip = await store.keyword_search(sid, "10.20.30.40")
        assert {r["id"] for r in res_ip} == {nid_host, nid_svc, nid_vuln}

        res_cve = await store.keyword_search(sid, "CVE-2023-44487")
        assert [r["id"] for r in res_cve] == [nid_vuln]

        # Schema filter
        res_filtered = await store.keyword_search(
            sid, "nginx", schema_type="network.service", limit=10
        )
        assert [r["id"] for r in res_filtered] == [nid_svc]

        # Untrusted FTS5 syntax characters never raise
        for tricky in ('"unclosed', "foo AND OR NOT *", "---", "https://x.local/a?b=1&c=2", "   "):
            out = await store.keyword_search(sid, tricky)
            assert isinstance(out, list)

        # update_node_data updates FTS5 index
        await store.update_node_data(sid, nid_host, {"alias": "bastion-primary"})
        res_alias = await store.keyword_search(sid, "bastion-primary")
        assert [r["id"] for r in res_alias] == [nid_host]
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_scoped_search_precedence_and_deterministic_ties() -> None:
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, sid = await store.get_or_create_default_session()

        # Two identical-structure hosts with different IPs for deterministic tie checks
        h1 = NetworkHost.create(ip="192.168.10.1", hostname="web-node", os="Debian")
        h2 = NetworkHost.create(ip="192.168.10.2", hostname="web-node", os="Debian")
        id1 = await store.upsert_finding(sid, h1)
        id2 = await store.upsert_finding(sid, h2)

        # Repeated calls produce identical deterministic ordering (id ASC on ties)
        first = await store.keyword_search(sid, "web-node", limit=10)
        second = await store.keyword_search(sid, "web-node", limit=10)
        assert [r["id"] for r in first] == [r["id"] for r in second]
        assert [r["id"] for r in first] == sorted([id1, id2])

        # Exact node_id lookup takes tier_rank=0 and authoritative=True
        exact_res = await store.search_findings(sid, query="web-node", node_id=id2, limit=10)
        assert exact_res["results"][0]["id"] == id2
        assert exact_res["results"][0]["match_type"] == "exact"
        assert exact_res["results"][0]["authoritative"] is True
        assert exact_res["results"][0]["score"] == 1.0

        # Exact 64-char hex ID in query string also resolves as exact
        hex_res = await store.search_findings(sid, query=id1, limit=10)
        assert hex_res["results"][0]["id"] == id1
        assert hex_res["results"][0]["match_type"] == "exact"
        assert hex_res["results"][0]["authoritative"] is True
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_search_session_isolation() -> None:
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws_id = await store.create_workspace("IsolationWS")
        s_a = await store.create_session(ws_id, "SessionA")
        s_b = await store.create_session(ws_id, "SessionB")

        # Populate session A with many matching nodes
        batch_a = [
            NetworkHost.create(ip=f"10.0.1.{i}", hostname=f"alpha-apache-{i}", os="Linux")
            for i in range(1, 25)
        ]
        await store.upsert_findings_batch(s_a, batch_a)

        # Populate session B with one matching node
        nid_b = await store.upsert_finding(
            s_b, NetworkHost.create(ip="10.0.2.1", hostname="alpha-apache-target", os="Linux")
        )

        kw_b = await store.keyword_search(s_b, "alpha-apache", limit=5)
        assert [r["id"] for r in kw_b] == [nid_b]

        scoped_b = await store.search_findings(s_b, query="alpha-apache", limit=5)
        assert [r["id"] for r in scoped_b["results"]] == [nid_b]
        assert all(r["session_id"] == s_b for r in scoped_b["results"])
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_safe_optional_index_degradation() -> None:
    # 1. sqlite-vec unavailable: FTS5 + exact still work, explicit unavailability reported
    with mock.patch("ether.graph.vector_index.sqlite_vec", None):
        store = GraphStore(":memory:")
        await store.initialize()
        try:
            _, sid = await store.get_or_create_default_session()
            nid = await store.upsert_finding(
                sid, NetworkHost.create(ip="10.5.5.5", hostname="redis-cache")
            )
            assert await store.semantic_search(sid, "redis-cache") == []

            res = await store.search_findings(sid, query="redis-cache")
            assert res["degraded"] is True
            assert res["unavailable_indexes"] == ["sqlite_vec"]
            assert res["indexes"] == {"exact": True, "fts5": True, "sqlite_vec": False}
            assert [r["id"] for r in res["results"]] == [nid]
        finally:
            await store.close()

    # 2. FTS5 unavailable + sqlite-vec unavailable: exact/structured retrieval still works
    with (
        mock.patch("ether.graph.search.FTS5_ENABLED", False),
        mock.patch("ether.graph.vector_index.sqlite_vec", None),
    ):
        store = GraphStore(":memory:")
        await store.initialize()
        try:
            _, sid = await store.get_or_create_default_session()
            nid = await store.upsert_finding(
                sid, NetworkHost.create(ip="10.6.6.6", hostname="vault-node")
            )
            assert await store.keyword_search(sid, "vault-node") == []

            res = await store.search_findings(sid, query="vault-node", schema_type="network.host")
            assert res["degraded"] is True
            assert res["unavailable_indexes"] == ["fts5", "sqlite_vec"]
            assert res["indexes"] == {"exact": True, "fts5": False, "sqlite_vec": False}
            # Exact/structured fallback via node_id still succeeds
            exact = await store.search_findings(sid, node_id=nid)
            assert [r["id"] for r in exact["results"]] == [nid]
        finally:
            await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_encrypted_store_privacy_and_export_redaction(tmp_path) -> None:
    crypto = CryptoEngine(b"k" * 32)
    db_path = tmp_path / "encrypted_search.db"
    store = GraphStore(str(db_path), crypto_engine=crypto)
    await store.initialize()
    try:
        _, sid = await store.get_or_create_default_session()
        cred = CredentialFound.create(
            context="ssh",
            username="ops-admin",
            password="SuperSecretPassword!987",
            host_ip="10.9.9.9",
            raw_data="Authorization: Bearer top-secret-bearer-xyz",
        )
        nid = await store.upsert_finding(sid, cred)

        # Plaintext secrets must NEVER exist in fts_findings on disk
        async with store._get_conn() as db:
            cur = await db.execute(
                "SELECT search_text FROM fts_findings WHERE session_id = ?", (sid,)
            )
            rows = await cur.fetchall()
            joined = " ".join(r[0] for r in rows)
            assert "SuperSecretPassword!987" not in joined
            assert "top-secret-bearer-xyz" not in joined

        # Searching for the secret returns nothing
        assert await store.keyword_search(sid, "SuperSecretPassword") == []
        assert await store.keyword_search(sid, "top-secret-bearer-xyz") == []

        # Searching for non-secret metadata still matches and returns decrypted data
        hits = await store.keyword_search(sid, "ops-admin")
        assert len(hits) == 1
        assert hits[0]["id"] == nid
        assert hits[0]["data"]["password"] == "SuperSecretPassword!987"

        # Export with redaction must not leak secrets into exported DB or its FTS index
        export_path = tmp_path / "exported_redacted.db"
        await store.export_session(sid, str(export_path), redact_credentials=True)

        exported_store = GraphStore(str(export_path))
        await exported_store.initialize()
        try:
            assert await exported_store.keyword_search(sid, "SuperSecretPassword") == []
            assert await exported_store.keyword_search(sid, "top-secret-bearer-xyz") == []
            async with exported_store._get_conn() as edb:
                ecur = await edb.execute("SELECT search_text FROM fts_findings")
                erows = await ecur.fetchall()
                assert "SuperSecretPassword" not in " ".join(r[0] for r in erows)
        finally:
            await exported_store.close()
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.fast
async def test_deletion_and_pruning_clean_fts_index() -> None:
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        ws1 = await store.create_workspace("WS1")
        ws2 = await store.create_workspace("WS2")
        s1 = await store.create_session(ws1, "S1")
        s2 = await store.create_session(ws2, "S2")

        nid1 = await store.upsert_finding(
            s1, WebEndpoint.create(url="http://s1.local/ephemeral", status_code=200, title="Temp1")
        )
        nid2 = await store.upsert_finding(
            s2, WebEndpoint.create(url="http://s2.local/ephemeral", status_code=200, title="Temp2")
        )

        # Mark s1 node stale and prune
        async with store._get_conn() as db:
            await db.execute(
                "UPDATE nodes SET status = 'stale', last_seen_at = '2020-01-01 00:00:00' WHERE id = ?",
                (nid1,),
            )
            await db.commit()

        assert await store.keyword_search(s1, "ephemeral", include_stale=False) == []
        assert len(await store.keyword_search(s1, "ephemeral", include_stale=True)) == 1

        pruned = await store.prune_stale_nodes(s1, max_age_seconds=100)
        assert pruned == 1
        assert await store.keyword_search(s1, "ephemeral", include_stale=True) == []

        # s2 still intact
        assert len(await store.keyword_search(s2, "ephemeral")) == 1

        # delete_session cleans FTS rows for that session
        nid1b = await store.upsert_finding(
            s1, NetworkHost.create(ip="10.1.1.1", hostname="delete-me-host")
        )
        assert len(await store.keyword_search(s1, "delete-me-host")) == 1
        await store.delete_session(s1)
        async with store._get_conn() as db:
            cur = await db.execute("SELECT count(*) FROM fts_findings WHERE session_id = ?", (s1,))
            assert (await cur.fetchone())[0] == 0
            cur2 = await db.execute(
                "SELECT count(*) FROM fts_findings WHERE session_id = ? AND node_id = ?",
                (s2, nid2),
            )
            assert (await cur2.fetchone())[0] == 1
        _ = nid1b

        # delete_workspace cleans FTS rows for workspace
        await store.delete_workspace(ws2)
        async with store._get_conn() as db:
            cur = await db.execute("SELECT count(*) FROM fts_findings WHERE session_id = ?", (s2,))
            assert (await cur.fetchone())[0] == 0
    finally:
        await store.close()


@pytest.mark.benchmark
@pytest.mark.asyncio
async def test_fts5_100k_nodes_p95_under_100ms(tmp_path) -> None:
    """Verify FTS5 keyword search and scoped search p95 < 100ms at 100k nodes."""
    db_file = tmp_path / "scale_100k.db"
    store = GraphStore(str(db_file))
    await store.initialize()
    try:
        ws_id = await store.create_workspace("Scale100kWS")
        s_bg = await store.create_session(ws_id, "Background90k")
        s_target = await store.create_session(ws_id, "Target10k")

        async with store._get_conn() as db:
            nodes_bg = []
            fts_bg = []
            for i in range(90_000):
                nid = f"bg-{i:06d}"
                nodes_bg.append(
                    (
                        s_bg,
                        nid,
                        "network.service",
                        f'{{"ip":"10.0.{i % 250}.{(i // 250) % 250}","port":{80 + (i % 50)}}}',
                        '{"product":"nginx","service_name":"http"}',
                        "confirmed",
                    )
                )
                fts_bg.append(
                    (
                        s_bg,
                        nid,
                        "network.service",
                        f"network.service nginx http server port {80 + (i % 50)} 10.0.{i % 250}.{(i // 250) % 250}",
                    )
                )
            await db.executemany(
                "INSERT INTO nodes (session_id, id, schema_type, pik_json, data_json, status) VALUES (?, ?, ?, ?, ?, ?)",
                nodes_bg,
            )
            await db.executemany(
                "INSERT INTO fts_findings (session_id, node_id, schema_type, search_text) VALUES (?, ?, ?, ?)",
                fts_bg,
            )

            nodes_tgt = []
            fts_tgt = []
            for i in range(10_000):
                nid = f"tgt-{i:05d}"
                nodes_tgt.append(
                    (
                        s_target,
                        nid,
                        "network.service",
                        f'{{"ip":"172.16.{i % 250}.{(i // 250) % 250}","port":{443 + (i % 20)}}}',
                        '{"product":"nginx","service_name":"https"}',
                        "confirmed",
                    )
                )
                fts_tgt.append(
                    (
                        s_target,
                        nid,
                        "network.service",
                        f"network.service nginx https server port {443 + (i % 20)} 172.16.{i % 250}.{(i // 250) % 250}",
                    )
                )
            await db.executemany(
                "INSERT INTO nodes (session_id, id, schema_type, pik_json, data_json, status) VALUES (?, ?, ?, ?, ?, ?)",
                nodes_tgt,
            )
            await db.executemany(
                "INSERT INTO fts_findings (session_id, node_id, schema_type, search_text) VALUES (?, ?, ?, ?)",
                fts_tgt,
            )
            await db.commit()

        latencies_ms = []
        for _ in range(20):
            t0 = time.perf_counter()
            res = await store.search_findings(
                s_target,
                query="nginx https server",
                limit=10,
                use_semantic=False,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            assert len(res["results"]) == 10
            assert all(r["session_id"] == s_target for r in res["results"])

        p95 = sorted(latencies_ms)[int(0.95 * len(latencies_ms)) - 1]
        p50 = statistics.median(latencies_ms)
        assert p95 < 100.0, f"100k FTS5 p95={p95:.2f}ms (p50={p50:.2f}ms) exceeded 100ms"
    finally:
        await store.close()
