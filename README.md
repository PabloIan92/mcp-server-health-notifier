# MCP Server Health Notifier

Deterministic offline engine for monitoring MCP server fleet health. Implements SSRF protection, input validation, rate limiting, and version-drift detection using **only Python 3.12 standard library** — zero third-party dependencies.

## Features

- **SSRF Protection**: Blocks private/reserved IP ranges (RFC 1918, RFC 4193, RFC 5737) via DNS resolution checks
- **Input Validation**: Strict URL scheme (http/https), port (80/443), and hostname validation
- **Rate Limiting**: Token-bucket algorithm (requests/second)
- **Version Drift Detection**: Compares `X-MCP-Version` header against expected version
- **Fleet Reporting**: Aggregated JSON reports with healthy/unhealthy/unknown counts
- **Tiered Limits**: Free tier (10 servers) vs Paid tier (100 servers)
- **CLI Interface**: Single-command fleet health checks with JSON output

## Installation

```bash
# No installation needed — pure stdlib Python 3.12
python3 cli.py --help
```

## Quick Start

Create a `servers.json` config:

```json
[
  {
    "server_id": "prod-api-1",
    "url": "https://api.example.com",
    "expected_version": "2.1.0",
    "check_interval_seconds": 60,
    "enabled": true
  },
  {
    "server_id": "staging-api",
    "url": "https://staging.example.com",
    "expected_version": "2.2.0-rc1"
  }
]
```

Run health check:

```bash
# Free tier (max 10 servers)
python3 cli.py --config servers.json

# Paid tier (max 100 servers)
python3 cli.py --config servers.json --paid

# Custom timeout & rate limit, pretty output to file
python3 cli.py --config servers.json --timeout 10 --rate-limit 0.5 --pretty --output report.json
```

Exit codes:
- `0` — All servers healthy
- `1` — Any server unhealthy/unknown or config error

## Programmatic Usage

```python
from core import ServerConfig, HealthEngine, MCPHealthEngine

servers = [
    ServerConfig(server_id="prod-1", url="https://api.example.com", expected_version="2.1.0"),
    ServerConfig(server_id="prod-2", url="https://api2.example.com"),
]

engine = HealthEngine(servers=servers, timeout_seconds=5.0, rate_limit_rps=1.0)
report = engine.check_fleet()

print(report.to_dict())
# Or access fields directly:
print(f"Healthy: {report.healthy_count}/{report.total_servers}")
for result in report.servers:
    if result.version_drift:
        print(f"DRIFT: {result.server_id} expected {result.server_version}")
```

## Configuration Schema

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `server_id` | string | Yes | — | Unique identifier |
| `url` | string | Yes | — | Base URL (scheme + host + optional port) |
| `expected_version` | string | No | `null` | Expected `X-MCP-Version` header value |
| `check_interval_seconds` | integer | No | `60` | Minimum 10 seconds |
| `enabled` | boolean | No | `true` | Skip if false |

## Security

- **SSRF Guard**: All hostnames resolved via `socket.getaddrinfo`; any private/reserved IP blocks the request
- **Scheme Allowlist**: Only `http` and `https`
- **Port Allowlist**: Only `80` and `443`
- **Timeout Enforcement**: Configurable per-request timeout (default 5s)
- **No Secrets in Code**: Configuration loaded from external JSON

## Testing

```bash
python3 -m unittest discover -s . -p test_*.py -v
```

## License

MIT
