"""MCP Server Health Notifier - Core Engine (Python 3.12 Stdlib Only).

Deterministic offline engine for monitoring MCP server fleet health.
Implements SSRF protection, input validation, rate limiting, and
version-drift detection without any third-party dependencies.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT_SECONDS: float = 5.0
DEFAULT_RATE_LIMIT_RPS: float = 1.0
DEFAULT_MAX_SERVERS_FREE: int = 10
DEFAULT_MAX_SERVERS_PAID: int = 100

# RFC 1918 / RFC 4193 / RFC 5737 private & reserved ranges (SSRF guard)
PRIVATE_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})

HEALTH_ENDPOINT_PATH: str = "/health"
VERSION_HEADER: str = "X-MCP-Version"
HEALTHY_STATUS: str = "healthy"
UNHEALTHY_STATUS: str = "unhealthy"
UNKNOWN_STATUS: str = "unknown"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ServerConfig:
    """Describes a single MCP server to monitor."""

    server_id: str
    url: str
    expected_version: str | None = None
    check_interval_seconds: int = 60
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.server_id or not self.server_id.strip():
            raise ValueError("server_id must be a non-empty string")
        if not self.url or not self.url.strip():
            raise ValueError("url must be a non-empty string")
        if self.check_interval_seconds < 10:
            raise ValueError("check_interval_seconds must be >= 10")


@dataclass(slots=True)
class HealthResult:
    """Result of a single health check."""

    server_id: str
    url: str
    status: str
    response_time_ms: float | None
    status_code: int | None
    server_version: str | None
    version_drift: bool
    error: str | None
    checked_at: str


@dataclass(slots=True)
class FleetReport:
    """Aggregated report for a fleet of MCP servers."""

    generated_at: str
    total_servers: int
    healthy_count: int
    unhealthy_count: int
    unknown_count: int
    version_drift_count: int
    servers: list[HealthResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "total_servers": self.total_servers,
            "healthy_count": self.healthy_count,
            "unhealthy_count": self.unhealthy_count,
            "unknown_count": self.unknown_count,
            "version_drift_count": self.version_drift_count,
            "servers": [
                {
                    "server_id": s.server_id,
                    "url": s.url,
                    "status": s.status,
                    "response_time_ms": s.response_time_ms,
                    "status_code": s.status_code,
                    "server_version": s.server_version,
                    "version_drift": s.version_drift,
                    "error": s.error,
                    "checked_at": s.checked_at,
                }
                for s in self.servers
            ],
        }


@dataclass(slots=True)
class RateLimiter:
    """Simple token-bucket rate limiter (requests per second)."""

    max_rps: float
    _tokens: float = field(init=False)
    _last_update: float = field(init=False, default_factory=time.monotonic)

    def __post_init__(self) -> None:
        self._tokens = float(self.max_rps)

    def allow(self) -> bool:
        now = time.monotonic()
        elapsed = now - self._last_update
        self._last_update = now
        self._tokens = min(self.max_rps, self._tokens + elapsed * self.max_rps)
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False


# ---------------------------------------------------------------------------
# Security & Validation
# ---------------------------------------------------------------------------


def is_private_or_resolved_private(host: str) -> bool:
    """Return True if host resolves to a private/reserved IP (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return True  # treat unresolvable as blocked
    for info in infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        for net in PRIVATE_NETWORKS:
            if ip in net:
                return True
    return False


def validate_url(url: str) -> tuple[bool, str | None]:
    """Validate URL scheme, host, port, and SSRF safety.

    Returns (is_ok, error_message_or_None).
    """
    if not url or not isinstance(url, str):
        return False, "url must be a non-empty string"

    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError as exc:
        return False, f"invalid url: {exc}"

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False, f"scheme '{parsed.scheme}' not allowed (http/https only)"

    if not parsed.hostname:
        return False, "url must include a hostname"

    if parsed.port is not None and parsed.port not in ALLOWED_PORTS:
        return False, f"port {parsed.port} not allowed (80/443 only)"

    if is_private_or_resolved_private(parsed.hostname):
        return False, f"host '{parsed.hostname}' resolves to private/reserved IP (SSRF blocked)"

    return True, None


def validate_server_config(config: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate a raw server config dict. Returns (ok, errors)."""
    errors: list[str] = []
    server_id = config.get("server_id")
    url = config.get("url")

    if not server_id or not isinstance(server_id, str) or not server_id.strip():
        errors.append("server_id is required and must be a non-empty string")
    if not url or not isinstance(url, str) or not url.strip():
        errors.append("url is required and must be a non-empty string")
    else:
        ok, err = validate_url(url)
        if not ok:
            errors.append(f"server '{server_id}': {err}")

    expected_version = config.get("expected_version")
    if expected_version is not None and not isinstance(expected_version, str):
        errors.append("expected_version must be a string if provided")

    check_interval = config.get("check_interval_seconds")
    if check_interval is not None:
        if not isinstance(check_interval, int) or check_interval < 10:
            errors.append("check_interval_seconds must be an integer >= 10")

    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Health Check Engine
# ---------------------------------------------------------------------------


class HealthEngine:
    """Core engine for checking MCP server health."""

    def __init__(
        self,
        servers: list[ServerConfig],
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        rate_limit_rps: float = DEFAULT_RATE_LIMIT_RPS,
        max_servers: int = DEFAULT_MAX_SERVERS_FREE,
    ) -> None:
        if len(servers) > max_servers:
            raise ValueError(f"too many servers: {len(servers)} > {max_servers}")
        self._servers = servers
        self._timeout = timeout_seconds
        self._rate_limiter = RateLimiter(rate_limit_rps)

    def check_server(self, server: ServerConfig) -> HealthResult:
        """Perform a single health check against one server."""
        if not self._rate_limiter.allow():
            time.sleep(1.0 / self._rate_limiter.max_rps)

        start = time.monotonic()
        checked_at = datetime.now(timezone.utc).isoformat()
        url = server.url.rstrip("/") + HEALTH_ENDPOINT_PATH

        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MCP-Health-Notifier/1.0"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                elapsed_ms = (time.monotonic() - start) * 1000
                status_code = resp.getcode()
                body = resp.read().decode("utf-8", errors="replace")
                server_version = resp.headers.get(VERSION_HEADER)

                # Parse JSON body for status
                status = UNKNOWN_STATUS
                try:
                    data = json.loads(body)
                    if isinstance(data, dict):
                        status = data.get("status", UNKNOWN_STATUS)
                except json.JSONDecodeError:
                    pass

                version_drift = False
                if server.expected_version and server_version:
                    version_drift = server.expected_version != server_version

                return HealthResult(
                    server_id=server.server_id,
                    url=server.url,
                    status=status,
                    response_time_ms=elapsed_ms,
                    status_code=status_code,
                    server_version=server_version,
                    version_drift=version_drift,
                    error=None,
                    checked_at=checked_at,
                )

        except urllib.error.HTTPError as exc:
            elapsed_ms = (time.monotonic() - start) * 1000
            return HealthResult(
                server_id=server.server_id,
                url=server.url,
                status=UNHEALTHY_STATUS,
                response_time_ms=elapsed_ms,
                status_code=exc.code,
                server_version=None,
                version_drift=False,
                error=f"HTTP {exc.code}: {exc.reason}",
                checked_at=checked_at,
            )
        except urllib.error.URLError as exc:
            elapsed_ms = (time.monotonic() - start) * 1000
            return HealthResult(
                server_id=server.server_id,
                url=server.url,
                status=UNKNOWN_STATUS,
                response_time_ms=elapsed_ms,
                status_code=None,
                server_version=None,
                version_drift=False,
                error=f"URL error: {exc.reason}",
                checked_at=checked_at,
            )
        except socket.timeout:
            elapsed_ms = (time.monotonic() - start) * 1000
            return HealthResult(
                server_id=server.server_id,
                url=server.url,
                status=UNKNOWN_STATUS,
                response_time_ms=elapsed_ms,
                status_code=None,
                server_version=None,
                version_drift=False,
                error="timeout",
                checked_at=checked_at,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = (time.monotonic() - start) * 1000
            return HealthResult(
                server_id=server.server_id,
                url=server.url,
                status=UNKNOWN_STATUS,
                response_time_ms=elapsed_ms,
                status_code=None,
                server_version=None,
                version_drift=False,
                error=f"unexpected: {exc}",
                checked_at=checked_at,
            )

    def check_fleet(self) -> FleetReport:
        """Check all enabled servers and return aggregated report."""
        results: list[HealthResult] = []
        for server in self._servers:
            if server.enabled:
                results.append(self.check_server(server))

        healthy = sum(1 for r in results if r.status == HEALTHY_STATUS)
        unhealthy = sum(1 for r in results if r.status == UNHEALTHY_STATUS)
        unknown = sum(1 for r in results if r.status == UNKNOWN_STATUS)
        drift = sum(1 for r in results if r.version_drift)

        return FleetReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            total_servers=len(results),
            healthy_count=healthy,
            unhealthy_count=unhealthy,
            unknown_count=unknown,
            version_drift_count=drift,
            servers=results,
        )


# Alias for backward compatibility / external imports
MCPHealthEngine = HealthEngine
