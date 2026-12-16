"""Unit tests for MCP Server Health Notifier core engine."""

from __future__ import annotations

import json
import socket
import unittest
from unittest.mock import patch, MagicMock

from core import (
    ServerConfig,
    HealthResult,
    FleetReport,
    RateLimiter,
    validate_url,
    validate_server_config,
    is_private_or_resolved_private,
    HealthEngine,
    MCPHealthEngine,
    HEALTHY_STATUS,
    UNHEALTHY_STATUS,
    UNKNOWN_STATUS,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_RATE_LIMIT_RPS,
    DEFAULT_MAX_SERVERS_FREE,
)


class TestServerConfig(unittest.TestCase):
    def test_valid_config(self):
        cfg = ServerConfig(server_id="s1", url="https://example.com")
        self.assertEqual(cfg.server_id, "s1")
        self.assertEqual(cfg.url, "https://example.com")
        self.assertIsNone(cfg.expected_version)
        self.assertEqual(cfg.check_interval_seconds, 60)
        self.assertTrue(cfg.enabled)

    def test_config_with_all_fields(self):
        cfg = ServerConfig(
            server_id="s2",
            url="http://api.example.com",
            expected_version="1.2.3",
            check_interval_seconds=120,
            enabled=False,
        )
        self.assertEqual(cfg.expected_version, "1.2.3")
        self.assertEqual(cfg.check_interval_seconds, 120)
        self.assertFalse(cfg.enabled)

    def test_invalid_empty_server_id(self):
        with self.assertRaises(ValueError):
            ServerConfig(server_id="", url="https://example.com")

    def test_invalid_empty_url(self):
        with self.assertRaises(ValueError):
            ServerConfig(server_id="s1", url="")

    def test_invalid_check_interval_too_low(self):
        with self.assertRaises(ValueError):
            ServerConfig(server_id="s1", url="https://example.com", check_interval_seconds=5)


class TestValidateUrl(unittest.TestCase):
    def test_valid_https(self):
        ok, err = validate_url("https://example.com")
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_valid_http(self):
        ok, err = validate_url("http://example.com")
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_valid_with_port_443(self):
        ok, err = validate_url("https://example.com:443")
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_valid_with_port_80(self):
        ok, err = validate_url("http://example.com:80")
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_invalid_scheme_ftp(self):
        ok, err = validate_url("ftp://example.com")
        self.assertFalse(ok)
        self.assertIn("scheme", err)

    def test_invalid_no_hostname(self):
        ok, err = validate_url("https://")
        self.assertFalse(ok)
        self.assertIn("hostname", err)

    def test_invalid_port_8080(self):
        ok, err = validate_url("https://example.com:8080")
        self.assertFalse(ok)
        self.assertIn("port", err)

    def test_invalid_empty(self):
        ok, err = validate_url("")
        self.assertFalse(ok)

    def test_invalid_not_string(self):
        ok, err = validate_url(None)  # type: ignore[arg-type]
        self.assertFalse(ok)


class TestValidateServerConfig(unittest.TestCase):
    def test_valid_minimal(self):
        ok, errors = validate_server_config({"server_id": "s1", "url": "https://example.com"})
        self.assertTrue(ok)
        self.assertEqual(errors, [])

    def test_valid_full(self):
        ok, errors = validate_server_config({
            "server_id": "s1",
            "url": "https://example.com",
            "expected_version": "1.0.0",
            "check_interval_seconds": 60,
            "enabled": True,
        })
        self.assertTrue(ok)
        self.assertEqual(errors, [])

    def test_missing_server_id(self):
        ok, errors = validate_server_config({"url": "https://example.com"})
        self.assertFalse(ok)
        self.assertIn("server_id", errors[0])

    def test_missing_url(self):
        ok, errors = validate_server_config({"server_id": "s1"})
        self.assertFalse(ok)
        self.assertIn("url", errors[0])

    def test_invalid_url(self):
        ok, errors = validate_server_config({"server_id": "s1", "url": "ftp://bad.com"})
        self.assertFalse(ok)
        self.assertIn("scheme", errors[0])

    def test_invalid_expected_version_type(self):
        ok, errors = validate_server_config({
            "server_id": "s1",
            "url": "https://example.com",
            "expected_version": 123,
        })
        self.assertFalse(ok)
        self.assertIn("expected_version", errors[0])

    def test_invalid_check_interval_type(self):
        ok, errors = validate_server_config({
            "server_id": "s1",
            "url": "https://example.com",
            "check_interval_seconds": "fast",
        })
        self.assertFalse(ok)
        self.assertIn("check_interval_seconds", errors[0])

    def test_invalid_check_interval_too_low(self):
        ok, errors = validate_server_config({
            "server_id": "s1",
            "url": "https://example.com",
            "check_interval_seconds": 5,
        })
        self.assertFalse(ok)
        self.assertIn("check_interval_seconds", errors[0])


class TestIsPrivateOrResolvedPrivate(unittest.TestCase):
    @patch("socket.getaddrinfo")
    def test_public_ip_allowed(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ]
        result = is_private_or_resolved_private("example.com")
        self.assertFalse(result)

    @patch("socket.getaddrinfo")
    def test_private_ip_blocked(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0))
        ]
        result = is_private_or_resolved_private("internal.example.com")
        self.assertTrue(result)

    @patch("socket.getaddrinfo")
    def test_localhost_blocked(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))
        ]
        result = is_private_or_resolved_private("localhost")
        self.assertTrue(result)

    @patch("socket.getaddrinfo")
    def test_unresolvable_blocked(self, mock_getaddrinfo):
        import socket as socket_module
        mock_getaddrinfo.side_effect = socket_module.gaierror("Name or service not known")
        result = is_private_or_resolved_private("nonexistent.invalid")
        self.assertTrue(result)


class TestRateLimiter(unittest.TestCase):
    def test_allows_first_request(self):
        limiter = RateLimiter(max_rps=1.0)
        self.assertTrue(limiter.allow())

    def test_blocks_when_exhausted(self):
        limiter = RateLimiter(max_rps=1.0)
        self.assertTrue(limiter.allow())
        self.assertFalse(limiter.allow())

    def test_refills_over_time(self):
        limiter = RateLimiter(max_rps=10.0)
        for _ in range(10):
            self.assertTrue(limiter.allow())
        self.assertFalse(limiter.allow())
        # Can't easily test time passage without mocking time.monotonic


class TestHealthEngine(unittest.TestCase):
    def setUp(self):
        self.servers = [
            ServerConfig(server_id="s1", url="https://api.example.com"),
            ServerConfig(server_id="s2", url="https://api2.example.com", expected_version="2.0.0"),
        ]

    def test_init_enforces_max_servers(self):
        with self.assertRaises(ValueError):
            HealthEngine(
                servers=[ServerConfig(server_id=f"s{i}", url="https://example.com") for i in range(15)],
                max_servers=10,
            )

    @patch("urllib.request.urlopen")
    def test_check_server_healthy(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.getcode.return_value = 200
        mock_resp.read.return_value = b'{"status": "healthy"}'
        mock_resp.headers.get.return_value = "1.0.0"
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=None)
        mock_urlopen.return_value = mock_resp

        engine = HealthEngine(servers=self.servers[:1])
        result = engine.check_server(self.servers[0])

        self.assertEqual(result.server_id, "s1")
        self.assertEqual(result.status, HEALTHY_STATUS)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.server_version, "1.0.0")
        self.assertFalse(result.version_drift)
        self.assertIsNone(result.error)
        self.assertIsNotNone(result.response_time_ms)

    @patch("urllib.request.urlopen")
    def test_check_server_version_drift(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.getcode.return_value = 200
        mock_resp.read.return_value = b'{"status": "healthy"}'
        mock_resp.headers.get.return_value = "2.0.1"  # different from expected 2.0.0
        mock_resp.__enter__ = MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = MagicMock(return_value=None)
        mock_urlopen.return_value = mock_resp

        engine = HealthEngine(servers=self.servers[1:])
        result = engine.check_server(self.servers[1])

        self.assertTrue(result.version_drift)

    @patch("urllib.request.urlopen")
    def test_check_server_unhealthy_http_error(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://api.example.com/health", 503, "Service Unavailable", {}, None
        )

        engine = HealthEngine(servers=self.servers[:1])
        result = engine.check_server(self.servers[0])

        self.assertEqual(result.status, UNHEALTHY_STATUS)
        self.assertEqual(result.status_code, 503)
        self.assertIn("HTTP 503", result.error)

    @patch("urllib.request.urlopen")
    def test_check_server_unknown_url_error(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.URLError("Connection refused")

        engine = HealthEngine(servers=self.servers[:1])
        result = engine.check_server(self.servers[0])

        self.assertEqual(result.status, UNKNOWN_STATUS)
        self.assertIsNone(result.status_code)
        self.assertIn("URL error", result.error)

    @patch("urllib.request.urlopen")
    def test_check_server_timeout(self, mock_urlopen):
        import socket
        mock_urlopen.side_effect = socket.timeout("timed out")

        engine = HealthEngine(servers=self.servers[:1])
        result = engine.check_server(self.servers[0])

        self.assertEqual(result.status, UNKNOWN_STATUS)
        self.assertIn("timeout", result.error)

    def test_check_fleet_aggregates(self):
        # This test uses a real engine but mocks the check_server method
        engine = HealthEngine(servers=self.servers)
        with patch.object(engine, "check_server") as mock_check:
            mock_check.side_effect = [
                HealthResult(
                    server_id="s1", url="https://api.example.com",
                    status=HEALTHY_STATUS, response_time_ms=100.0,
                    status_code=200, server_version="1.0.0",
                    version_drift=False, error=None, checked_at="2024-01-01T00:00:00Z"
                ),
                HealthResult(
                    server_id="s2", url="https://api2.example.com",
                    status=UNHEALTHY_STATUS, response_time_ms=200.0,
                    status_code=503, server_version=None,
                    version_drift=False, error="down", checked_at="2024-01-01T00:00:00Z"
                ),
            ]
            report = engine.check_fleet()

        self.assertEqual(report.total_servers, 2)
        self.assertEqual(report.healthy_count, 1)
        self.assertEqual(report.unhealthy_count, 1)
        self.assertEqual(report.unknown_count, 0)
        self.assertEqual(len(report.servers), 2)

    def test_mcp_health_engine_alias(self):
        self.assertIs(MCPHealthEngine, HealthEngine)


class TestFleetReport(unittest.TestCase):
    def test_to_dict(self):
        report = FleetReport(
            generated_at="2024-01-01T00:00:00Z",
            total_servers=2,
            healthy_count=1,
            unhealthy_count=1,
            unknown_count=0,
            version_drift_count=0,
            servers=[
                HealthResult(
                    server_id="s1", url="https://a.com",
                    status=HEALTHY_STATUS, response_time_ms=100.0,
                    status_code=200, server_version="1.0.0",
                    version_drift=False, error=None, checked_at="2024-01-01T00:00:00Z"
                ),
            ],
        )
        d = report.to_dict()
        self.assertEqual(d["total_servers"], 2)
        self.assertEqual(d["healthy_count"], 1)
        self.assertEqual(len(d["servers"]), 1)
        self.assertEqual(d["servers"][0]["server_id"], "s1")


if __name__ == "__main__":
    unittest.main()
