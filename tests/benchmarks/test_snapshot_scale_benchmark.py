"""Dedicated regression benchmark for 100k-node snapshot top-k selection (#36)."""

import time
import tracemalloc

import pytest

from ether.graph.store import GraphStore
from ether.graph.telemetry import GraphTelemetryCompiler
from ether.schemas.network import NetworkService

pytestmark = pytest.mark.benchmark


@pytest.mark.asyncio
async def test_snapshot_100k_top_k_p95_and_memory():
    """Measure advisory p95 against the 1.0s target and verify bounded peak memory at 100,000 nodes with budget 2,000."""
    store = GraphStore(":memory:")
    await store.initialize()
    try:
        _, session_id = await store.get_or_create_default_session()

        findings = [
            NetworkService.create(
                host_ip=f"10.{i // 60000}.0.1",
                port=(i % 60000) + 1,
                protocol="tcp",
                service_name="http",
            )
            for i in range(100_000)
        ]
        for offset in range(0, len(findings), 1000):
            await store.upsert_findings_batch(session_id, findings[offset : offset + 1000])

        compiler = GraphTelemetryCompiler(store, session_id)

        # Warm-up run
        warmup = await compiler.compile_telemetry_snapshot(max_tokens=2000)
        assert warmup["graph_summary"]["total_nodes"] == 100_002
        assert len(warmup["budgeted_findings"]) > 0

        # Measured runs
        samples = []
        for _ in range(5):
            started = time.perf_counter()
            snap = await compiler.compile_telemetry_snapshot(max_tokens=2000)
            samples.append(time.perf_counter() - started)
            assert [f["pik"] for f in snap["budgeted_findings"]] == [
                f["pik"] for f in warmup["budgeted_findings"]
            ]

        samples.sort()
        p95 = samples[int(len(samples) * 0.95)]
        print(f"100k snapshot p95={p95:.3f}s (target < 1.0s), samples={samples}")

        # Peak memory measurement
        tracemalloc.start()
        await compiler.compile_telemetry_snapshot(max_tokens=2000)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_mib = peak_bytes / (1024 * 1024)
        print(f"100k snapshot peak={peak_mib:.2f} MiB")
        assert peak_mib < 150.0, f"Peak traced memory={peak_mib:.1f} MiB (expected < 150 MiB)"
    finally:
        await store.close()
