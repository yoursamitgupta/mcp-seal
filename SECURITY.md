# Security Policy

## Zero-Egress & Privacy Guarantee

`mcp-seal` is designed as a **100% local-first, zero-egress security boundary**:
- Makes **zero outbound network requests** (no telemetry, no crash reporting, no cloud API calls).
- Never writes intercepted tool arguments or detected secrets to disk; alerts emitted to `stderr` contain only rule IDs, severities, and JSON field paths—never raw secret values.
- Uses linear-time, deterministic pattern scanners with **zero regex backtracking** (immune to ReDoS).
- Spawns upstream MCP servers strictly via argument lists (`std::process::Command`), never via shell interpolation.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Report privately via GitHub Security Advisories or email `security@example.com` with:
1. A minimal reproduction (JSON-RPC transcript or schema payload)
2. Expected vs. actual `mcp-seal` behavior
3. Affected version and OS/architecture

We aim to acknowledge reports within 48 hours and ship a verified fix within 7 days.
