"""Verify snapshot budget defaults and overrides at passive telemetry entry points."""

import json

import pytest
import pytest_asyncio

from ether import Ether
from ether.cli.router import async_main
from ether.config import EtherSettings, TelemetrySettings
from ether.graph.store import GraphStore
from ether.mcp.server import create_mcp_server
from ether.schemas.network import NetworkHost


@pytest_asyncio.fixture
async def snapshot_graph(tmp_path):
    db_path = tmp_path / "graph.db"
    store = GraphStore(str(db_path))
    await store.initialize()
    try:
        _, session_id = await store.get_or_create_default_session()
        await store.upsert_finding(session_id, NetworkHost.create(ip="192.0.2.1", os="x" * 500))
        yield store, session_id
    finally:
        await store.close()


@pytest.mark.fast
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("flags", "includes_host"),
    [
        ([], False),
        (["--max-tokens", "1000"], True),
        (["--budget", "1000", "--max-tokens", "100"], True),
        (["--max-tokens", "100", "--budget", "1000"], True),
    ],
)
async def test_cli_snapshot_budget(snapshot_graph, tmp_path, capsys, flags, includes_host):
    store, session_id = snapshot_graph
    config = tmp_path / "config.toml"
    config.write_text("[telemetry]\ndefault_token_budget = 100\n")

    assert (
        await async_main(
            [
                "telemetry",
                "snapshot",
                session_id,
                "--db",
                store.db_path,
                "--config",
                str(config),
                *flags,
            ]
        )
        == 0
    )
    snapshot = json.loads(capsys.readouterr().out)
    assert snapshot["graph_summary"]["total_nodes"] == 1
    assert bool(snapshot["budgeted_findings"]) is includes_host


@pytest.mark.fast
@pytest.mark.asyncio
async def test_mcp_snapshot_budget(snapshot_graph):
    store, session_id = snapshot_graph
    settings = EtherSettings(telemetry=TelemetrySettings(default_token_budget=100))
    server = create_mcp_server(store, default_session_id=session_id, settings=settings)

    result = await server.call_tool("get_telemetry_snapshot", {})
    assert not result.is_error
    snapshot = json.loads(result.content[0].text)
    assert snapshot["session_id"] == session_id
    assert snapshot["graph_summary"]["total_nodes"] == 1
    assert snapshot["budgeted_findings"] == []

    result = await server.call_tool("get_telemetry_snapshot", {"token_budget": 1000})
    assert not result.is_error
    snapshot = json.loads(result.content[0].text)
    assert [finding["pik"] for finding in snapshot["budgeted_findings"]] == [{"ip": "192.0.2.1"}]


@pytest.mark.fast
@pytest.mark.asyncio
async def test_sdk_snapshot_budget(snapshot_graph):
    store, session_id = snapshot_graph
    settings = EtherSettings(telemetry=TelemetrySettings(default_token_budget=100))
    async with Ether.open(
        db_path=store.db_path, session_id=session_id, settings=settings
    ) as client:
        snapshot = await client.snapshot()
        assert snapshot["session_id"] == session_id
        assert snapshot["graph_summary"]["total_nodes"] == 1
        assert snapshot["budgeted_findings"] == []

        snapshot = await client.snapshot(token_budget=1000)
        assert [finding["pik"] for finding in snapshot["budgeted_findings"]] == [
            {"ip": "192.0.2.1"}
        ]
