import pytest

from ether.schemas.network import NetworkHost, NetworkService
from ether.schemas.web import WebEndpoint
from tools.nikto.adapter import NiktoAdapter


@pytest.fixture
def adapter():
    return NiktoAdapter()


def test_nikto_build_command(adapter):
    # 1. Target is web.endpoint
    endpoint = WebEndpoint.create(url="http://192.168.1.1:8080/test")
    cmd = adapter.build_command(endpoint, {"flags": "-h {target} -Tuning x"})
    assert cmd[0] == "nikto"
    assert "-h" in cmd
    assert "http://192.168.1.1:8080/test" in cmd

    # 2. Target is network.service
    service = NetworkService.create(host_ip="10.0.0.5", port=443, protocol="tcp")
    cmd_svc = adapter.build_command(service, {"flags": "-h {target} -p {port}"})
    assert "10.0.0.5" in cmd_svc
    assert "443" in cmd_svc

    # 3. Target is network.host
    host = NetworkHost.create(ip="127.0.0.1")
    cmd_host = adapter.build_command(host, {"flags": "-h {target}"})
    assert "127.0.0.1" in cmd_host


@pytest.mark.asyncio
async def test_nikto_parse_output(adapter):
    sample_output = """
- Nikto v2.1.6
---------------------------------------------------------------------------
+ Target IP:          192.168.1.50
+ Target Hostname:    target.local
+ Target Port:        80
+ Start Time:         2026-08-26 12:00:00 (GMT0)
---------------------------------------------------------------------------
+ Server: Apache/2.4.41 (Ubuntu)
+ Retrieved x-powered-by header: PHP/7.4.3
+ /admin/: Directory indexing found.
+ OSVDB-3268: /icons/: Directory indexing found.
+ OSVDB-112004: /cgi-bin/test.cgi: Site appears vulnerable to the 'Shellshock' vulnerability.
+ OSVDB-3092: /test/: This might be interesting...
+ 0 host(s) tested
"""
    endpoint = WebEndpoint.create(url="http://192.168.1.50")
    findings = [f async for f in adapter.parse_output(sample_output, endpoint)]

    assert len(findings) >= 4

    # 1. Directory indexing finding
    dir_idx = next(
        f
        for f in findings
        if f.schema_type == "web.vulnerability"
        and "Directory indexing found" in f.data["description"]
        and "/admin/" in f.pik["url"]
    )
    assert dir_idx.pik["url"] == "http://192.168.1.50/admin/"
    assert dir_idx.data["vuln_type"] == "misconfiguration"

    # 2. Shellshock OSVDB finding
    shellshock = next(
        f
        for f in findings
        if f.schema_type == "web.vulnerability" and "Shellshock" in f.data["description"]
    )
    assert shellshock.pik["url"] == "http://192.168.1.50/cgi-bin/test.cgi"
    assert shellshock.data["vuln_type"] == "OSVDB-112004"

    # 3. Generic OSVDB finding with path
    osvdb_icon = next(
        f
        for f in findings
        if f.schema_type == "web.vulnerability" and "OSVDB-3268" in f.data["vuln_type"]
    )
    assert osvdb_icon.pik["url"] == "http://192.168.1.50/icons/"


@pytest.mark.asyncio
async def test_nikto_parse_host_level_findings(adapter):
    sample_output = """
+ Server: Apache/2.4.41 (Ubuntu)
+ Retrieved x-powered-by header: PHP/7.4.3
"""
    host = NetworkHost.create(ip="10.0.0.1")
    findings = [f async for f in adapter.parse_output(sample_output, host)]

    assert len(findings) == 2
    for f in findings:
        assert f.schema_type == "vulnerability.found"
        assert f.pik["host_ip"] == "10.0.0.1"
        assert f.data["severity"] == "info"


def test_nikto_build_command_default_target_fallback(adapter):
    endpoint = WebEndpoint.create(url="http://127.0.0.1:8000")
    assert adapter.build_command(endpoint, {}) == ["nikto", "-h", "http://127.0.0.1:8000/"]

    service = NetworkService.create(host_ip="10.0.0.5", port=8443, protocol="tcp")
    assert adapter.build_command(service, {}) == ["nikto", "-h", "10.0.0.5", "-p", "8443"]


@pytest.mark.asyncio
async def test_nikto_parse_modern_method_and_generic_findings(adapter):
    sample_output = """
\x1b[32m- Nikto v2.5.0\x1b[0m
---------------------------------------------------------------------------
+ Target IP:          127.0.0.1
+ Target Hostname:    127.0.0.1
+ Target Port:        8000
+ Start Time:         2026-12-16 03:00:00 (GMT0)
---------------------------------------------------------------------------
+ Server: Werkzeug/3.0.1 Python/3.12.0
+ GET /: The anti-clickjacking X-Frame-Options header is not present.
+ GET /admin/: Directory indexing found.
+ OPTIONS /: Allowed HTTP Methods: GET, HEAD, POST, OPTIONS .
+ /login.php?next=/admin: Redirect target may be open.
+ The X-Content-Type-Options header is not set.
+ Cookie sessionid created without the httponly flag.
+ Uncommon header 'x-custom-header' found, with contents: dev
+ No CGI Directories found (use '-C all' to force check all possible dirs)
+ 7864 requests: 0 error(s) and 8 item(s) reported on remote host
+ Scan terminated:  0 error(s) and 8 item(s) reported on remote host
+ End Time:           2026-12-16 03:00:02 (GMT0) (2 seconds)
---------------------------------------------------------------------------
+ 1 host(s) tested
"""
    endpoint = WebEndpoint.create(url="http://127.0.0.1:8000")
    findings = [f async for f in adapter.parse_output(sample_output, endpoint)]

    assert len(findings) == 8
    descriptions = [f.data.get("description", "") for f in findings]
    assert any("X-Frame-Options" in d for d in descriptions)
    assert any("Directory indexing found" in d for d in descriptions)
    assert any("Allowed HTTP Methods" in d for d in descriptions)
    assert any("Redirect target may be open" in d for d in descriptions)
    assert any("X-Content-Type-Options" in d for d in descriptions)
    assert any("httponly flag" in d for d in descriptions)
    assert any("x-custom-header" in d for d in descriptions)
    assert not any(
        "requests:" in d or "Scan terminated" in d or "No CGI" in d for d in descriptions
    )

    admin_finding = next(
        f for f in findings if f.schema_type == "web.vulnerability" and "/admin/" in f.pik["url"]
    )
    assert admin_finding.pik["url"] == "http://127.0.0.1:8000/admin/"

    query_finding = next(
        f
        for f in findings
        if f.schema_type == "web.vulnerability" and "/login.php?next=/admin" in f.pik["url"]
    )
    assert query_finding.pik["url"] == "http://127.0.0.1:8000/login.php?next=/admin"


def test_nikto_sanitize_output_strips_trailers(adapter):
    raw = """- Nikto v2.5.0
+ Target IP: 127.0.0.1
+ GET /admin/: Directory indexing found.
+ 7864 requests: 0 error(s) and 1 item(s) reported on remote host
+ Scan terminated: 0 error(s) and 1 item(s) reported on remote host
+ 1 host(s) tested
"""
    cleaned = adapter.sanitize_output(raw)
    assert "Directory indexing found" in cleaned
    assert "Nikto v2.5.0" not in cleaned
    assert "Target IP:" not in cleaned
    assert "requests:" not in cleaned
    assert "Scan terminated:" not in cleaned
    assert "host(s) tested" not in cleaned
