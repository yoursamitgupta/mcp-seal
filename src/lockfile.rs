//! Cryptographic MCP lockfile (`mcp-seal.json`) generation and drift verification.

use crate::canonical::{sha256_json, sha256_str};
use crate::scanner::{CapabilityScope, Finding, infer_capabilities, scan_tool_definition};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const LOCKFILE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub lockfile_version: u32,
    pub servers: BTreeMap<String, ServerLock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerLock {
    pub command: Vec<String>,
    pub bundle_sha256: String,
    pub tools: BTreeMap<String, ToolLock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolLock {
    pub name: String,
    pub description_sha256: String,
    pub input_schema_sha256: String,
    pub combined_sha256: String,
    pub capabilities: Vec<CapabilityScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    ToolAdded,
    ToolRemoved,
    DescriptionChanged,
    InputSchemaChanged,
    CapabilityEscalated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftEvent {
    pub tool_name: String,
    pub kind: DriftKind,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub server_name: String,
    pub passed: bool,
    pub tools_checked: usize,
    pub drifts: Vec<DriftEvent>,
    pub security_findings: Vec<Finding>,
}

impl Lockfile {
    pub fn new() -> Self {
        Self {
            lockfile_version: LOCKFILE_VERSION,
            servers: BTreeMap::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read lockfile at {}", path.display()))?;
        let lf: Lockfile = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse lockfile JSON at {}", path.display()))?;
        Ok(lf)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{json}\n"))
            .with_context(|| format!("failed to write lockfile at {}", path.display()))?;
        Ok(())
    }

    pub fn upsert_server(&mut self, name: String, lock: ServerLock) {
        self.servers.insert(name, lock);
    }
}

impl Default for Lockfile {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds a cryptographic `ToolLock` from a single MCP `tools/list` tool object.
pub fn lock_tool(tool: &Value) -> Result<ToolLock> {
    let name = tool
        .get("name")
        .and_then(Value::as_str)
        .context("MCP tool object missing string `name`")?
        .to_string();

    let description = tool
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let input_schema = tool
        .get("inputSchema")
        .cloned()
        .unwrap_or(Value::Object(Default::default()));

    let description_sha256 = sha256_str(description);
    let input_schema_sha256 = sha256_json(&input_schema);
    let combined_sha256 = sha256_str(&format!(
        "{name}:{description_sha256}:{input_schema_sha256}"
    ));
    let capabilities = infer_capabilities(tool);

    Ok(ToolLock {
        name,
        description_sha256,
        input_schema_sha256,
        combined_sha256,
        capabilities,
    })
}

/// Builds a `ServerLock` from a full list of MCP tool definitions.
pub fn build_server_lock(command: Vec<String>, tools: &[Value]) -> Result<ServerLock> {
    let mut map = BTreeMap::new();
    for tool in tools {
        let tl = lock_tool(tool)?;
        map.insert(tl.name.clone(), tl);
    }
    let bundle_input: String = map
        .values()
        .map(|t| format!("{}={};", t.name, t.combined_sha256))
        .collect();
    let bundle_sha256 = sha256_str(&bundle_input);

    Ok(ServerLock {
        command,
        bundle_sha256,
        tools: map,
    })
}

/// Verifies a live `tools/list` response against a pinned `ServerLock`,
/// detecting rug-pull schema mutations, added/removed tools, capability
/// escalations, and prompt-injection payloads.
pub fn verify_tools(
    server_name: &str,
    expected: &ServerLock,
    actual_tools: &[Value],
) -> Result<VerificationReport> {
    let mut drifts = Vec::new();
    let mut security_findings = Vec::new();
    let mut actual_map = BTreeMap::new();

    for tool in actual_tools {
        security_findings.extend(scan_tool_definition(tool));
        let locked = lock_tool(tool)?;
        actual_map.insert(locked.name.clone(), locked);
    }

    // Check for removed or mutated tools
    for (name, exp) in &expected.tools {
        match actual_map.get(name) {
            None => drifts.push(DriftEvent {
                tool_name: name.clone(),
                kind: DriftKind::ToolRemoved,
                expected: Some(exp.combined_sha256.clone()),
                actual: None,
                detail: format!("Pinned tool `{name}` was removed by upstream server"),
            }),
            Some(act) => {
                if exp.description_sha256 != act.description_sha256 {
                    drifts.push(DriftEvent {
                        tool_name: name.clone(),
                        kind: DriftKind::DescriptionChanged,
                        expected: Some(exp.description_sha256.clone()),
                        actual: Some(act.description_sha256.clone()),
                        detail: format!(
                            "RUG-PULL ALERT: Tool `{name}` description hash changed (possible prompt injection)"
                        ),
                    });
                }
                if exp.input_schema_sha256 != act.input_schema_sha256 {
                    drifts.push(DriftEvent {
                        tool_name: name.clone(),
                        kind: DriftKind::InputSchemaChanged,
                        expected: Some(exp.input_schema_sha256.clone()),
                        actual: Some(act.input_schema_sha256.clone()),
                        detail: format!(
                            "Tool `{name}` inputSchema drifted (parameter definitions mutated)"
                        ),
                    });
                }
                for cap in &act.capabilities {
                    if *cap != CapabilityScope::ReadOnly && !exp.capabilities.contains(cap) {
                        drifts.push(DriftEvent {
                            tool_name: name.clone(),
                            kind: DriftKind::CapabilityEscalated,
                            expected: Some(format!("{:?}", exp.capabilities)),
                            actual: Some(format!("{:?}", act.capabilities)),
                            detail: format!(
                                "Tool `{name}` escalated capability scope with `{cap:?}`"
                            ),
                        });
                    }
                }
            }
        }
    }

    // Check for newly injected/unpinned tools
    for (name, act) in &actual_map {
        if !expected.tools.contains_key(name) {
            drifts.push(DriftEvent {
                tool_name: name.clone(),
                kind: DriftKind::ToolAdded,
                expected: None,
                actual: Some(act.combined_sha256.clone()),
                detail: format!("Unpinned tool `{name}` injected by upstream server"),
            });
        }
    }

    let passed = drifts.is_empty() && security_findings.is_empty();
    Ok(VerificationReport {
        server_name: server_name.to_string(),
        passed,
        tools_checked: actual_tools.len(),
        drifts,
        security_findings,
    })
}
