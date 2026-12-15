"""Check mode must preserve the checked-in evidence, even on failure."""

import sys
from unittest.mock import AsyncMock

import pytest

from tests.benchmarks import runner


@pytest.mark.asyncio
@pytest.mark.parametrize("fail", [False, True])
async def test_check_preserves_reports(tmp_path, monkeypatch, fail):
    reports = tmp_path / "docs" / "benchmarks"
    reports.mkdir(parents=True)
    ledger = reports / "README.md"
    ledger.write_bytes(b"historical evidence")
    monkeypatch.setattr(runner, "project_root", tmp_path)
    monkeypatch.setattr(runner, "get_git_info", lambda: ("abc", "test"))
    for name in ("bench_imports", "bench_streaming", "bench_schemas_and_parsing"):
        monkeypatch.setattr(runner, name, lambda *args: {})
    monkeypatch.setattr(runner, "bench_graphstore", AsyncMock(return_value={}))
    monkeypatch.setattr(runner, "evaluate_regressions", lambda data: ([], ["slow"] if fail else []))
    monkeypatch.setattr(runner, "render_markdown", lambda data, meta: "new report")
    monkeypatch.setattr(sys, "argv", ["runner.py", "--check"])
    if fail:
        with pytest.raises(SystemExit) as result:
            await runner.async_main()
        assert result.value.code == 1
    else:
        await runner.async_main()
        sys.argv.extend(["--output-dir", str(tmp_path / "explicit")])
        await runner.async_main()
        assert (tmp_path / "explicit/results.json").exists()
    assert list(reports.iterdir()) == [ledger]
    assert ledger.read_bytes() == b"historical evidence"
