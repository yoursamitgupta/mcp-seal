# Contributing to `mcp-lock`

We welcome bug reports, new detection rules, ecosystem wrappers, and documentation improvements.

## Development Setup

```bash
git clone https://github.com/example/mcp-lock.git
cd mcp-lock
cargo test
cargo clippy --all-targets
```

## Guidelines

- Keep the core dependency tree minimal and offline-testable.
- Never commit real secrets or API keys in test fixtures; construct synthetic test tokens dynamically in Rust tests.
- Every new scanner rule must include at least one positive test and one negative (no false-positive) test.
- Run `cargo fmt --check`, `cargo clippy --all-targets`, and `cargo test` before opening a PR.
