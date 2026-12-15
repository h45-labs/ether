"""Use only private loopback listeners. Never change host firewall state."""

import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ether.config import ExecutionSettings
from ether.core.executor import Executor, sanitize_subprocess_env
from ether.core.privilege import PrivilegeGovernor
from tools.tls_probe.adapter import TlsProbeAdapter


def test_required_namespace_fails_closed():
    with patch("shutil.which", return_value=None), pytest.raises(PermissionError):
        PrivilegeGovernor.build_isolated_worker_command(["fixture"], use_netns=True)
    with pytest.raises(PermissionError):
        PrivilegeGovernor.build_isolated_worker_command(
            ["fixture"], uds_path="/run/ether/worker.sock", use_netns=True
        )
    with pytest.raises(ValueError):
        PrivilegeGovernor.build_isolated_worker_command(
            ["fixture"], use_netns=True, allowed_cidrs=["127.0.0.1/24"]
        )
    executor = Executor(
        settings=SimpleNamespace(execution=ExecutionSettings(privilege_use_netns=True))
    )
    with pytest.raises(PermissionError):
        executor.check_isolation(TlsProbeAdapter())


_CHILD = """
import os, socket
from pathlib import Path
status=Path('/proc/self/status').read_text().splitlines()
assert all(int(line.split()[1],16)==0 for line in status if line.startswith(('CapEff:', 'CapBnd:')))
assert 'GITHUB_FIXTURE' not in os.environ
print(os.readlink('/proc/self/ns/net'))
with socket.socket() as listener:
    listener.bind(('0.0.0.0',0))
    listener.listen()
    for host in ('127.0.0.1','127.0.0.2'):
        with socket.socket() as client:
            client.settimeout(0.5)
            print(client.connect_ex((host,listener.getsockname()[1]))==0)
"""


def test_kernel_default_deny_and_explicit_allow():
    if sys.platform != "linux":
        pytest.skip("Requires Linux network namespaces")
    env = sanitize_subprocess_env({"GITHUB_FIXTURE": "canary", "PATH": "/usr/bin:/usr/sbin"})
    for allowed, expected in [([], ["False", "False"]), (["127.0.0.1/32"], ["True", "False"])]:
        try:
            argv = PrivilegeGovernor.build_isolated_worker_command(
                [sys.executable, "-I", "-S", "-c", _CHILD], use_netns=True, allowed_cidrs=allowed
            )
        except PermissionError as exc:
            if os.environ.get("ETHER_REQUIRE_NETNS_TEST") == "1":
                raise
            pytest.skip(str(exc))
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=10)
        if (
            proc.returncode
            and "unshare failed" in proc.stderr
            and os.environ.get("ETHER_REQUIRE_NETNS_TEST") != "1"
        ):
            pytest.skip("User namespaces unavailable")
        assert proc.returncode == 0, proc.stderr
        namespace, *results = proc.stdout.splitlines()
        assert namespace != os.readlink("/proc/self/ns/net")
        assert results == expected
