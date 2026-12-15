//! Deterministic canonical JSON serialization and SHA-256 hashing.
//!
//! Ensures semantically identical JSON schemas always produce the exact same
//! cryptographic digest regardless of object key ordering or whitespace.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Recursively sorts all JSON object keys lexicographically so serialization
/// is canonical and order-independent.
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::with_capacity(map.len());
            for k in keys {
                sorted.insert(k.clone(), canonicalize_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Serializes any JSON value into a compact, canonical string.
pub fn canonical_json(value: &Value) -> String {
    let canonical = canonicalize_value(value);
    serde_json::to_string(&canonical).unwrap_or_default()
}

/// Computes the lowercase hex SHA-256 digest of a UTF-8 string.
pub fn sha256_str(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Computes the canonical SHA-256 digest of a JSON value.
pub fn sha256_json(value: &Value) -> String {
    sha256_str(&canonical_json(value))
}
