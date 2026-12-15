"""Persisted graph names shared by finding constructors, storage and analytics."""

HOST = "network.host"
SERVICE = "network.service"
ENDPOINT = "web.endpoint"
VULNERABILITIES = frozenset({"vulnerability.found", "web.vulnerability"})

HAS_SERVICE = "has_service"
HOSTS_SERVICE = "hosts_service"
HOSTS_ENDPOINT = "hosts_endpoint"
HAS_VULNERABILITY = "has_vulnerability"
# Older graph exports may use the generic relation. Never rewrite saved edges.
SERVICE_RELATIONS = frozenset({HAS_SERVICE, HOSTS_SERVICE, "hosts"})
