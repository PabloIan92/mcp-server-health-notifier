# MCP Server Health Notifier — Launch Copy

## SEO Title
MCP Server Health Notifier — Zero-Dependency Python Fleet Health & Version-Drift Checker

## Short Description
Monitor Model Context Protocol (MCP) server fleets from CI or cron with strict SSRF protection, token-bucket rate limiting, version-drift detection, and structured JSON reports. Pure Python 3.12 stdlib, zero pip dependencies.

## Pricing Tiers
- **Free OSS CLI (MIT):** Up to 10 MCP servers, deterministic `/health` checks, SSRF guardrails, JSON output, non-zero exit code on failure.
- **Pro Managed Monitoring ($29/mo):** Up to 100 MCP servers, 1-minute check intervals, Slack/PagerDuty alert routing, and hosted status page.

## FAQ
- **Does it require third-party packages?** No. It runs on Python 3.12 standard library only.
- **How does it prevent SSRF?** Every target hostname is DNS-resolved and checked against RFC 1918, loopback, link-local, and reserved IP ranges before any HTTP request is made.
- **Can I run it in GitHub Actions?** Yes. `python3 cli.py --config servers.json --pretty` returns exit code `0` when all servers are healthy and `1` when any server is unhealthy or unreachable.
