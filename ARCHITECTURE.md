# Architecture

## Design Goals

1. **Sub-millisecond hot path:** MCP stdio servers are spawned per client session; security checks must add negligible latency (`<15 µs` p99).
2. **Zero runtime conflicts & minimal supply-chain risk:** Compiled Rust binary (`<1 MB`) with no external regex engine or runtime interpreter.
3. **Deterministic cryptographic pinning:** Semantically identical JSON schemas must hash identically regardless of object key ordering.

## Modules

- `src/canonical.rs` — Recursively sorts JSON object keys lexicographically and computes lowercase hex SHA-256 digests (`sha256_json`, `sha256_str`).
- `src/lockfile.rs` — Defines `mcp-seal.json` (`Lockfile`, `ServerLock`, `ToolLock`), computes per-tool `description_sha256`, `input_schema_sha256`, `combined_sha256`, and server-wide `bundle_sha256`, and diffs live `tools/list` responses into typed `DriftEvent`s (`ToolAdded`, `ToolRemoved`, `DescriptionChanged`, `InputSchemaChanged`, `CapabilityEscalated`).
- `src/scanner.rs` — Linear-time deterministic scanners:
  - **Tool poisoning:** detects hidden instruction tags (`<IMPORTANT>`), prompt overrides, and `.env` / `~/.ssh` exfiltration lures.
  - **Unicode smuggling:** detects zero-width and bidirectional override characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`).
  - **Argument secret/PII guard:** detects PEM private keys, AWS Access Key IDs, GitHub PATs, `sk-`/`sk_live_` API keys, JWTs, `.env` secret assignments, US SSNs, and Luhn-valid payment cards.
  - **Capability inference:** classifies tools into `Filesystem`, `Network`, `Shell`, `Credentials`, `Database`, or `ReadOnly`.
- `src/proxy.rs` — Bidirectional stdio JSON-RPC 2.0 reverse proxy (`Enforce` and `Audit` modes) plus handshake probe (`fetch_server_tools`) and built-in `mock-server`.
  - `-32001`: Schema drift, rug pull, or unpinned tool invocation blocked.
  - `-32002`: Secret or PII exfiltration attempt blocked before reaching the upstream server.
- `src/demo.rs` — Self-contained end-to-end rug-pull demonstration and 10,000-iteration microbenchmark harness.
