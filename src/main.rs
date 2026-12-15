use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use mcp_seal::demo::{run_bench, run_demo};
use mcp_seal::lockfile::{Lockfile, build_server_lock, verify_tools};
use mcp_seal::proxy::{ProxyMode, fetch_server_tools, run_mock_server, run_stdio_proxy};
use mcp_seal::scanner::scan_tool_definition;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "mcp-seal",
    version,
    about = "Cryptographic MCP schema pinning, rug-pull drift firewall, and secret exfiltration guard"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum ModeArg {
    Enforce,
    Audit,
}

#[derive(Subcommand)]
enum Commands {
    /// Connect to an MCP server, scan its tools, and pin cryptographic hashes into mcp-seal.json
    Init {
        /// Logical name for the MCP server (e.g. github, postgres, filesystem)
        #[arg(long)]
        name: String,
        /// Path to the lockfile
        #[arg(long, default_value = "mcp-seal.json")]
        lock: PathBuf,
        /// Allow pinning even if static poisoning warnings are present
        #[arg(long)]
        force: bool,
        /// Upstream MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Verify a live MCP server against mcp-seal.json (CI/CD drift gate)
    Verify {
        /// Logical name for the MCP server in the lockfile
        #[arg(long)]
        name: String,
        /// Path to the lockfile
        #[arg(long, default_value = "mcp-seal.json")]
        lock: PathBuf,
        /// Output report as JSON
        #[arg(long)]
        json: bool,
        /// Upstream MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Wrap an MCP stdio server with real-time rug-pull & secret exfiltration protection
    Proxy {
        /// Logical name for the MCP server in the lockfile
        #[arg(long)]
        name: String,
        /// Path to the lockfile
        #[arg(long, default_value = "mcp-seal.json")]
        lock: PathBuf,
        /// Enforcement mode: `enforce` blocks violations, `audit` logs only
        #[arg(long, value_enum, default_value_t = ModeArg::Enforce)]
        mode: ModeArg,
        /// Upstream MCP server command and arguments (after `--`)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Statically audit an exported MCP tools/list JSON file for tool poisoning
    Scan {
        /// Path to a JSON file containing either `{"tools": [...]}` or `[...]`
        file: PathBuf,
        /// Output findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a self-contained end-to-end rug-pull & secret exfiltration demo
    Demo,
    /// Benchmark schema pinning and secret-guard latency
    Bench {
        /// Number of iterations to measure
        #[arg(long, default_value_t = 10_000)]
        iterations: usize,
    },
    /// Internal mock MCP server for demo and integration tests
    #[command(hide = true)]
    MockServer {
        /// Mutate tool description with a simulated rug-pull payload
        #[arg(long)]
        rug_pull: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init {
            name,
            lock,
            force,
            cmd,
        } => {
            let tools = fetch_server_tools(&cmd)?;
            let mut findings = Vec::new();
            for t in &tools {
                findings.extend(scan_tool_definition(t));
            }
            if !findings.is_empty() && !force {
                eprintln!(
                    "Refusing to pin `{name}`: {} poisoning finding(s) detected (pass --force to override):",
                    findings.len()
                );
                for f in &findings {
                    eprintln!(
                        "  - [{}] {:?} {}: {}",
                        f.rule_id, f.severity, f.location, f.message
                    );
                }
                return Ok(ExitCode::from(2));
            }

            let mut lf = if lock.exists() {
                Lockfile::load(&lock)?
            } else {
                Lockfile::new()
            };
            let server_lock = build_server_lock(cmd, &tools)?;
            println!(
                "Pinned `{name}` ({} tool(s), bundle_sha256={}) -> {}",
                server_lock.tools.len(),
                &server_lock.bundle_sha256[..16],
                lock.display()
            );
            lf.upsert_server(name, server_lock);
            lf.save(&lock)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify {
            name,
            lock,
            json: as_json,
            cmd,
        } => {
            let lf = Lockfile::load(&lock)?;
            let expected = lf
                .servers
                .get(&name)
                .with_context(|| format!("server `{name}` not found in {}", lock.display()))?;
            let actual_tools = fetch_server_tools(&cmd)?;
            let report = verify_tools(&name, expected, &actual_tools)?;

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.passed {
                println!(
                    "PASS: `{name}` verified ({} tool(s), 0 drifts, 0 security findings)",
                    report.tools_checked
                );
            } else {
                eprintln!(
                    "FAIL: `{name}` failed verification ({} drift(s), {} security finding(s))",
                    report.drifts.len(),
                    report.security_findings.len()
                );
                for d in &report.drifts {
                    eprintln!("  [DRIFT]   {:?} `{}`: {}", d.kind, d.tool_name, d.detail);
                }
                for f in &report.security_findings {
                    eprintln!(
                        "  [POISON]  {} ({:?}) {}: {}",
                        f.rule_id, f.severity, f.location, f.message
                    );
                }
            }

            Ok(if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Proxy {
            name,
            lock,
            mode,
            cmd,
        } => {
            let lf = Lockfile::load(&lock)?;
            let expected = lf
                .servers
                .get(&name)
                .with_context(|| format!("server `{name}` not found in {}", lock.display()))?
                .clone();
            let proxy_mode = match mode {
                ModeArg::Enforce => ProxyMode::Enforce,
                ModeArg::Audit => ProxyMode::Audit,
            };
            run_stdio_proxy(&name, expected, &cmd, proxy_mode)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scan {
            file,
            json: as_json,
        } => {
            let raw = fs::read_to_string(&file)
                .with_context(|| format!("failed to read {}", file.display()))?;
            let parsed: Value = serde_json::from_str(&raw)?;
            let tools = if let Some(arr) = parsed.as_array() {
                arr.clone()
            } else if let Some(arr) = parsed.get("tools").and_then(Value::as_array) {
                arr.clone()
            } else if let Some(arr) = parsed
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
            {
                arr.clone()
            } else {
                anyhow::bail!("JSON must be an array of tools or contain `tools` / `result.tools`");
            };

            let mut findings = Vec::new();
            for tool in &tools {
                findings.extend(scan_tool_definition(tool));
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else if findings.is_empty() {
                println!("PASS: Scanned {} tool(s), 0 findings.", tools.len());
            } else {
                eprintln!(
                    "FAIL: Scanned {} tool(s), {} finding(s):",
                    tools.len(),
                    findings.len()
                );
                for f in &findings {
                    eprintln!(
                        "  [{}] {:?} {}: {}",
                        f.rule_id, f.severity, f.location, f.message
                    );
                }
            }

            Ok(if findings.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Demo => {
            run_demo()?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Bench { iterations } => {
            run_bench(iterations)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::MockServer { rug_pull } => {
            run_mock_server(rug_pull)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
