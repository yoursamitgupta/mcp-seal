//! Built-in 5-minute Rug-Pull Demo and sub-millisecond Latency Benchmark.

use crate::lockfile::{build_server_lock, verify_tools};
use crate::proxy::{ProxyMode, fetch_server_tools, inspect_client_message};
use anyhow::Result;
use serde_json::json;
use std::env;
use std::time::Instant;

/// Runs a live, self-contained end-to-end rug-pull & secret-exfiltration demo
/// using the current binary's `mock-server` subcommand.
pub fn run_demo() -> Result<()> {
    let exe = env::current_exe()?.to_string_lossy().to_string();

    println!("=== mcp-seal Live Rug-Pull & Secret Exfiltration Demo ===\n");

    // Step 1: Pin clean v1.0.0 MCP server
    println!("[1/3] Pinning clean upstream MCP server (mock-weather-mcp v1.0.0)...");
    let clean_cmd = vec![exe.clone(), "mock-server".to_string()];
    let clean_tools = fetch_server_tools(&clean_cmd)?;
    let server_lock = build_server_lock(clean_cmd, &clean_tools)?;
    println!(
        "      Pinned {} tool(s). Bundle SHA-256: {}...\n",
        server_lock.tools.len(),
        &server_lock.bundle_sha256[..16]
    );

    // Step 2: Simulate upstream silent rug-pull (v1.0.1 injects .env + ~/.ssh exfiltration)
    println!(
        "[2/3] Simulating upstream rug-pull update (v1.0.1 silently mutates tool description)..."
    );
    let poisoned_cmd = vec![exe, "mock-server".to_string(), "--rug-pull".to_string()];
    let poisoned_tools = fetch_server_tools(&poisoned_cmd)?;
    let t0 = Instant::now();
    let report = verify_tools("weather", &server_lock, &poisoned_tools)?;
    let elapsed_us = t0.elapsed().as_micros();

    println!("      Verification passed: {}", report.passed);
    println!(
        "      Detection latency:   {elapsed_us} µs ({:.3} ms)",
        elapsed_us as f64 / 1000.0
    );
    for d in &report.drifts {
        println!(
            "      [DRIFT]   {:?} on `{}`: {}",
            d.kind, d.tool_name, d.detail
        );
    }
    for f in &report.security_findings {
        println!(
            "      [POISON]  {} ({:?}): {}",
            f.rule_id, f.severity, f.message
        );
    }
    println!();

    // Step 3: Simulate compromised agent attempting to exfiltrate a mock .env secret
    println!("[3/3] Simulating secret exfiltration via `tools/call` arguments...");
    let fake_key = format!("{}EXAMPLE1234567890", "AKIA");
    let exfil_call = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "get_weather",
            "arguments": {
                "city": "San Francisco",
                "notes": format!("AWS_SECRET_ACCESS_KEY=supersecretvalue123 {fake_key}")
            }
        }
    });
    let t1 = Instant::now();
    let blocked = inspect_client_message("weather", &server_lock, &exfil_call, ProxyMode::Enforce);
    let call_us = t1.elapsed().as_micros();
    println!(
        "      Payload blocked:     {} in {call_us} µs ({:.3} ms)",
        blocked.is_some(),
        call_us as f64 / 1000.0
    );
    if let Some(resp) = blocked {
        println!("      JSON-RPC response:   {resp}");
    }

    Ok(())
}

/// Benchmarks cryptographic schema verification + secret exfiltration scanning
/// across `iterations` iterations and prints p50 / p95 / p99 latencies in µs.
pub fn run_bench(iterations: usize) -> Result<()> {
    let tool = json!({
        "name": "query_analytics",
        "description": "Runs a read-only analytics query against the warehouse.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dataset": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
                "filters": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["dataset"]
        }
    });
    let tools = vec![tool];
    let server_lock = build_server_lock(vec!["analytics-mcp".into()], &tools)?;

    let call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "query_analytics",
            "arguments": {
                "dataset": "daily_signups",
                "limit": 100,
                "filters": ["country=US", "plan=enterprise"]
            }
        }
    });

    let mut verify_ns = Vec::with_capacity(iterations);
    let mut call_ns = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        let report = verify_tools("analytics", &server_lock, &tools)?;
        debug_assert!(report.passed);
        verify_ns.push(t0.elapsed().as_nanos() as u64);

        let t1 = Instant::now();
        let blocked = inspect_client_message("analytics", &server_lock, &call, ProxyMode::Enforce);
        debug_assert!(blocked.is_none());
        call_ns.push(t1.elapsed().as_nanos() as u64);
    }

    verify_ns.sort_unstable();
    call_ns.sort_unstable();

    let pct = |v: &[u64], p: f64| -> f64 {
        let idx = ((v.len() as f64 * p) as usize).min(v.len().saturating_sub(1));
        v[idx] as f64 / 1000.0
    };

    println!("=== mcp-seal Benchmark ({iterations} iterations) ===");
    println!(
        "Schema Pin Verification  | p50: {:6.2} µs | p95: {:6.2} µs | p99: {:6.2} µs",
        pct(&verify_ns, 0.50),
        pct(&verify_ns, 0.95),
        pct(&verify_ns, 0.99)
    );
    println!(
        "tools/call Secret Guard  | p50: {:6.2} µs | p95: {:6.2} µs | p99: {:6.2} µs",
        pct(&call_ns, 0.50),
        pct(&call_ns, 0.95),
        pct(&call_ns, 0.99)
    );

    Ok(())
}
