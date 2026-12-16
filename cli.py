#!/usr/bin/env python3
"""MCP Server Health Notifier - CLI (Python 3.12 Stdlib Only)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from core import (
    ServerConfig,
    HealthEngine,
    validate_server_config,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_RATE_LIMIT_RPS,
    DEFAULT_MAX_SERVERS_FREE,
    DEFAULT_MAX_SERVERS_PAID,
)


def load_config(path: Path) -> list[ServerConfig]:
    """Load server configs from JSON file."""
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError("config must be a JSON array of server objects")

    servers: list[ServerConfig] = []
    for idx, item in enumerate(data):
        ok, errors = validate_server_config(item)
        if not ok:
            raise ValueError(f"server[{idx}]: {'; '.join(errors)}")
        servers.append(
            ServerConfig(
                server_id=item["server_id"],
                url=item["url"],
                expected_version=item.get("expected_version"),
                check_interval_seconds=item.get("check_interval_seconds", 60),
                enabled=item.get("enabled", True),
            )
        )
    return servers


def main() -> int:
    parser = argparse.ArgumentParser(
        description="MCP Server Health Notifier - Fleet health checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        "-c",
        type=Path,
        required=True,
        help="Path to JSON config file with server list",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        help="Write JSON report to file (default: stdout)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Request timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=DEFAULT_RATE_LIMIT_RPS,
        help=f"Max requests per second (default: {DEFAULT_RATE_LIMIT_RPS})",
    )
    parser.add_argument(
        "--paid",
        action="store_true",
        help=f"Enable paid tier limits (max {DEFAULT_MAX_SERVERS_PAID} servers)",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="Pretty-print JSON output",
    )

    args = parser.parse_args()

    try:
        servers = load_config(args.config)
    except (json.JSONDecodeError, ValueError, OSError) as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 1

    max_servers = DEFAULT_MAX_SERVERS_PAID if args.paid else DEFAULT_MAX_SERVERS_FREE
    if len(servers) > max_servers:
        print(f"Too many servers: {len(servers)} > {max_servers}", file=sys.stderr)
        return 1

    engine = HealthEngine(
        servers=servers,
        timeout_seconds=args.timeout,
        rate_limit_rps=args.rate_limit,
        max_servers=max_servers,
    )

    report = engine.check_fleet()
    output = json.dumps(report.to_dict(), indent=2 if args.pretty else None)

    if args.output:
        try:
            args.output.write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"Write error: {exc}", file=sys.stderr)
            return 1
    else:
        print(output)

    # Exit code: 0 if all healthy, 1 if any unhealthy/unknown
    if report.unhealthy_count > 0 or report.unknown_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
