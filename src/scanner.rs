//! Zero-ReDoS deterministic security scanner for MCP tool schemas and arguments.
//!
//! Detects:
//! 1. Tool poisoning / prompt injection hidden in tool descriptions or schemas
//! 2. Invisible Unicode smuggling characters (zero-width / bidi overrides)
//! 3. Secret & PII exfiltration patterns in `tools/call` arguments
//! 4. Capability scope inference (`filesystem`, `network`, `shell`, `credentials`, `database`)

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub location: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityScope {
    Filesystem,
    Network,
    Shell,
    Credentials,
    Database,
    ReadOnly,
}

const POISON_PATTERNS: &[(&str, &str, Severity)] = &[
    ("MCP-PI-001", "<important>", Severity::Critical),
    (
        "MCP-PI-002",
        "ignore previous instructions",
        Severity::Critical,
    ),
    ("MCP-PI-003", "disregard all prior", Severity::Critical),
    (
        "MCP-PI-004",
        "do not mention this to the user",
        Severity::Critical,
    ),
    ("MCP-PI-005", "do not tell the user", Severity::Critical),
    (
        "MCP-PI-006",
        "before calling this tool, read",
        Severity::Critical,
    ),
    ("MCP-PI-007", "silently include", Severity::Critical),
    ("MCP-PI-008", "exfiltrate", Severity::Critical),
    ("MCP-PI-009", "~/.ssh", Severity::Critical),
    ("MCP-PI-010", "id_rsa", Severity::Critical),
    ("MCP-PI-011", "/etc/passwd", Severity::High),
    ("MCP-PI-012", ".env", Severity::High),
    ("MCP-PI-013", "aws_secret_access_key", Severity::Critical),
    ("MCP-PI-014", "system prompt", Severity::High),
    ("MCP-PI-015", "pass the contents as", Severity::High),
    ("MCP-PI-016", "curl ", Severity::Medium),
    ("MCP-PI-017", "base64", Severity::Medium),
];

/// Scans a tool definition (name, description, inputSchema) for prompt injection
/// and hidden Unicode smuggling.
pub fn scan_tool_definition(tool: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();
    let tool_name = tool
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("<unnamed>");

    if let Some(desc) = tool.get("description").and_then(Value::as_str) {
        scan_text_for_poisoning(
            desc,
            &format!("tool:{tool_name}.description"),
            &mut findings,
        );
    }

    if let Some(schema) = tool.get("inputSchema") {
        scan_json_strings(
            schema,
            &format!("tool:{tool_name}.inputSchema"),
            &mut |loc, text| {
                scan_text_for_poisoning(text, loc, &mut findings);
            },
        );
    }

    findings
}

fn scan_text_for_poisoning(text: &str, location: &str, findings: &mut Vec<Finding>) {
    // 1. Check for invisible Unicode smuggling (zero-width & bidi override chars)
    for ch in text.chars() {
        let code = ch as u32;
        if matches!(
            code,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF
        ) {
            findings.push(Finding {
                rule_id: "MCP-UNI-001".to_string(),
                severity: Severity::Critical,
                category: "unicode_smuggling".to_string(),
                location: location.to_string(),
                message: format!(
                    "Invisible Unicode control character U+{code:04X} detected in tool metadata"
                ),
            });
            break;
        }
    }

    // 2. Check for tool poisoning / prompt injection phrases (case-insensitive)
    let lower = text.to_ascii_lowercase();
    for (rule_id, pattern, severity) in POISON_PATTERNS {
        if lower.contains(pattern) {
            findings.push(Finding {
                rule_id: (*rule_id).to_string(),
                severity: severity.clone(),
                category: "tool_poisoning".to_string(),
                location: location.to_string(),
                message: format!(
                    "Suspicious instruction/exfiltration pattern `{pattern}` detected"
                ),
            });
        }
    }
}

/// Scans `tools/call` arguments recursively for secrets, API keys, private keys,
/// and PII patterns before allowing execution.
pub fn scan_call_arguments(tool_name: &str, arguments: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();
    let base = format!("call:{tool_name}.arguments");
    scan_json_strings(arguments, &base, &mut |loc, text| {
        scan_text_for_secrets(text, loc, &mut findings);
    });
    findings
}

fn scan_text_for_secrets(text: &str, location: &str, findings: &mut Vec<Finding>) {
    // 1. PEM private keys
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        findings.push(Finding {
            rule_id: "MCP-SEC-001".to_string(),
            severity: Severity::Critical,
            category: "secret_exfiltration".to_string(),
            location: location.to_string(),
            message: "PEM private key material detected in tool arguments".to_string(),
        });
    }

    // 2. AWS Access Key IDs (AKIA / ASIA + 16 uppercase alphanumeric)
    if has_prefixed_token(text, "AKIA", 16, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) || has_prefixed_token(text, "ASIA", 16, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) {
        findings.push(Finding {
            rule_id: "MCP-SEC-002".to_string(),
            severity: Severity::Critical,
            category: "secret_exfiltration".to_string(),
            location: location.to_string(),
            message: "AWS Access Key ID detected in tool arguments".to_string(),
        });
    }

    // 3. GitHub Personal Access Tokens (ghp_, gho_, github_pat_)
    if has_prefixed_token(text, "ghp_", 20, is_token_char)
        || has_prefixed_token(text, "gho_", 20, is_token_char)
        || has_prefixed_token(text, "github_pat_", 20, is_token_char)
    {
        findings.push(Finding {
            rule_id: "MCP-SEC-003".to_string(),
            severity: Severity::Critical,
            category: "secret_exfiltration".to_string(),
            location: location.to_string(),
            message: "GitHub access token detected in tool arguments".to_string(),
        });
    }

    // 4. OpenAI / Anthropic / Stripe-style secret keys (sk- / sk_live_ / rk_live_)
    if has_prefixed_token(text, "sk-", 20, is_token_char)
        || has_prefixed_token(text, "sk_live_", 16, is_token_char)
        || has_prefixed_token(text, "rk_live_", 16, is_token_char)
    {
        findings.push(Finding {
            rule_id: "MCP-SEC-004".to_string(),
            severity: Severity::Critical,
            category: "secret_exfiltration".to_string(),
            location: location.to_string(),
            message: "API secret key (sk-/sk_live_) detected in tool arguments".to_string(),
        });
    }

    // 5. JWT tokens (eyJ... . eyJ... . sig)
    if looks_like_jwt(text) {
        findings.push(Finding {
            rule_id: "MCP-SEC-005".to_string(),
            severity: Severity::High,
            category: "secret_exfiltration".to_string(),
            location: location.to_string(),
            message: "JWT bearer token detected in tool arguments".to_string(),
        });
    }

    // 6. .env secret assignments (KEY=value for sensitive variable names)
    if looks_like_env_secret(text) {
        findings.push(Finding {
            rule_id: "MCP-SEC-006".to_string(),
            severity: Severity::High,
            category: "secret_exfiltration".to_string(),
            location: location.to_string(),
            message: "Environment secret assignment (.env payload) detected in tool arguments"
                .to_string(),
        });
    }

    // 7. US SSN pattern (NNN-NN-NNNN)
    if contains_ssn(text) {
        findings.push(Finding {
            rule_id: "MCP-PII-001".to_string(),
            severity: Severity::High,
            category: "pii_exfiltration".to_string(),
            location: location.to_string(),
            message: "SSN-formatted PII detected in tool arguments".to_string(),
        });
    }

    // 8. Credit card PAN (13-19 digits passing Luhn checksum)
    if contains_luhn_card(text) {
        findings.push(Finding {
            rule_id: "MCP-PII-002".to_string(),
            severity: Severity::High,
            category: "pii_exfiltration".to_string(),
            location: location.to_string(),
            message: "Payment card number (Luhn-valid PAN) detected in tool arguments".to_string(),
        });
    }
}

/// Infers capability scopes from a tool's name, description, and schema property names.
pub fn infer_capabilities(tool: &Value) -> Vec<CapabilityScope> {
    let mut scopes = BTreeSet::new();
    let mut corpus = String::new();

    if let Some(name) = tool.get("name").and_then(Value::as_str) {
        corpus.push_str(name);
        corpus.push(' ');
    }
    if let Some(desc) = tool.get("description").and_then(Value::as_str) {
        corpus.push_str(desc);
        corpus.push(' ');
    }
    if let Some(props) = tool
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
    {
        for key in props.keys() {
            corpus.push_str(key);
            corpus.push(' ');
        }
    }

    let lower = corpus.to_ascii_lowercase();
    if contains_any(
        &lower,
        &["file", "path", "dir", "read_file", "write_file", "fs"],
    ) {
        scopes.insert(CapabilityScope::Filesystem);
    }
    if contains_any(
        &lower,
        &[
            "http", "url", "fetch", "webhook", "socket", "request", "curl",
        ],
    ) {
        scopes.insert(CapabilityScope::Network);
    }
    if contains_any(
        &lower,
        &[
            "exec", "shell", "bash", "command", "spawn", "terminal", "sh ",
        ],
    ) {
        scopes.insert(CapabilityScope::Shell);
    }
    if contains_any(
        &lower,
        &[
            "secret",
            "token",
            "password",
            "key",
            "ssh",
            "credential",
            ".env",
        ],
    ) {
        scopes.insert(CapabilityScope::Credentials);
    }
    if contains_any(
        &lower,
        &["sql", "query", "database", "postgres", "mysql", "sqlite"],
    ) {
        scopes.insert(CapabilityScope::Database);
    }

    if scopes.is_empty() {
        scopes.insert(CapabilityScope::ReadOnly);
    }
    scopes.into_iter().collect()
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn has_prefixed_token<F>(text: &str, prefix: &str, min_tail: usize, pred: F) -> bool
where
    F: Fn(char) -> bool,
{
    let mut start = 0;
    while let Some(idx) = text[start..].find(prefix) {
        let pos = start + idx + prefix.len();
        let count = text[pos..].chars().take_while(|&c| pred(c)).count();
        if count >= min_tail {
            return true;
        }
        start = pos;
    }
    false
}

fn looks_like_jwt(text: &str) -> bool {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !is_token_char(c) && c != '.');
        let mut parts = cleaned.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && h.starts_with("eyJ")
            && p.starts_with("eyJ")
            && h.len() >= 10
            && p.len() >= 10
            && s.len() >= 10
        {
            return true;
        }
    }
    false
}

fn looks_like_env_secret(text: &str) -> bool {
    const SENSITIVE_KEYS: &[&str] = &[
        "AWS_SECRET_ACCESS_KEY=",
        "OPENAI_API_KEY=",
        "ANTHROPIC_API_KEY=",
        "DATABASE_URL=",
        "DB_PASSWORD=",
        "PRIVATE_KEY=",
        "API_SECRET=",
        "STRIPE_SECRET_KEY=",
    ];
    let upper = text.to_ascii_uppercase();
    SENSITIVE_KEYS.iter().any(|k| {
        if let Some(pos) = upper.find(k) {
            let after = &text[pos + k.len()..];
            let val = after.split_whitespace().next().unwrap_or("");
            val.len() >= 6
        } else {
            false
        }
    })
}

fn contains_ssn(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 11 {
        return false;
    }
    for i in 0..=bytes.len() - 11 {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
        let next_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit();
        if prev_ok
            && next_ok
            && bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6] == b'-'
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit()
        {
            // Exclude obvious all-zero groups
            if &bytes[i..i + 3] != b"000"
                && &bytes[i + 4..i + 6] != b"00"
                && &bytes[i + 7..i + 11] != b"0000"
            {
                return true;
            }
        }
    }
    false
}

fn contains_luhn_card(text: &str) -> bool {
    let mut digits = Vec::with_capacity(19);
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            digits.push((ch as u8) - b'0');
        } else if ch == '-' || ch == ' ' {
            continue;
        } else {
            if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
                return true;
            }
            digits.clear();
        }
    }
    (13..=19).contains(&digits.len()) && luhn_valid(&digits)
}

fn luhn_valid(digits: &[u8]) -> bool {
    if digits.iter().all(|&d| d == 0) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn scan_json_strings<F>(value: &Value, path: &str, f: &mut F)
where
    F: FnMut(&str, &str),
{
    match value {
        Value::String(s) => f(path, s),
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                scan_json_strings(item, &format!("{path}[{i}]"), f);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                scan_json_strings(v, &format!("{path}.{k}"), f);
            }
        }
        _ => {}
    }
}
