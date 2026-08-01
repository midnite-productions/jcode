//! Redact-then-canonicalize, and the digest over the redacted canonical form.
//!
//! Canonical form: JSON lines, run-varying identifiers replaced with the
//! literal `"<redacted>"`, keys sorted, no trailing whitespace. Raw output is
//! never digested: [`sha256_digest`] only accepts a [`RedactedCanonical`],
//! and the only way to obtain one is [`redact_and_canonicalize`].

use serde_json::Value;
use sha2::{Digest, Sha256};

/// The fixed literal substituted for every run-varying identifier value.
pub const REDACTED: &str = "<redacted>";

/// Canonicalized, redacted JSON-lines text. Only constructible through
/// [`redact_and_canonicalize`], so holding one is proof that redaction ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedCanonical(String);

impl RedactedCanonical {
    /// The canonical text: one compact JSON object per line, keys sorted,
    /// no trailing whitespace on any line and no trailing newline.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A line that could not be canonicalized. Never guess at malformed input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalizeError {
    /// Zero-based index of the offending line.
    pub line: usize,
    /// Parser message. Carries no input bytes beyond what serde reports.
    pub message: String,
}

impl std::fmt::Display for CanonicalizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {} is not valid JSON: {}", self.line, self.message)
    }
}

impl std::error::Error for CanonicalizeError {}

/// Redact every run-varying identifier, then canonicalize.
///
/// `run_varying_keys` names the JSON object keys whose values vary per run
/// (e.g. `session_id`, `request_id`). Matching keys at any nesting depth get
/// their value replaced with [`REDACTED`]. Blank lines are dropped; a
/// non-JSON line is an error, not a guess.
pub fn redact_and_canonicalize(
    input: &str,
    run_varying_keys: &[&str],
) -> Result<RedactedCanonical, CanonicalizeError> {
    let mut lines = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed).map_err(|e| CanonicalizeError {
            line: idx,
            message: e.to_string(),
        })?;
        let redacted = redact_value(value, run_varying_keys);
        let mut line = String::new();
        write_canonical(&redacted, &mut line);
        lines.push(line);
    }
    Ok(RedactedCanonical(lines.join("\n")))
}

/// SHA-256, computed over the redacted canonical form only.
pub fn sha256_digest(canonical: &RedactedCanonical) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_str().as_bytes());
    let bytes = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    Sha256Digest(hex)
}

/// Lowercase-hex SHA-256 digest of a [`RedactedCanonical`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn redact_value(value: Value, run_varying_keys: &[&str]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    if run_varying_keys.contains(&k.as_str()) {
                        (k, Value::String(REDACTED.to_string()))
                    } else {
                        (k, redact_value(v, run_varying_keys))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| redact_value(v, run_varying_keys))
                .collect(),
        ),
        other => other,
    }
}

/// Compact JSON with object keys sorted, independent of any `preserve_order`
/// feature another workspace crate might switch on in serde_json.
fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*key).clone()).to_string());
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_sorted_and_output_is_compact() {
        let c = redact_and_canonicalize("{\"b\": 1, \"a\": {\"z\": 2, \"y\": 3}}", &[]).unwrap();
        assert_eq!(c.as_str(), "{\"a\":{\"y\":3,\"z\":2},\"b\":1}");
    }

    #[test]
    fn no_trailing_whitespace_on_any_line() {
        let c = redact_and_canonicalize("{\"a\": 1}   \n\n  {\"b\": 2}\t\n", &[]).unwrap();
        for line in c.as_str().lines() {
            assert_eq!(line, line.trim_end());
        }
        assert!(!c.as_str().ends_with(char::is_whitespace));
    }

    #[test]
    fn nested_run_varying_keys_are_redacted() {
        let c = redact_and_canonicalize(
            "{\"outer\": {\"session_id\": \"deep-1\"}, \"list\": [{\"session_id\": \"deep-2\"}]}",
            &["session_id"],
        )
        .unwrap();
        assert!(!c.as_str().contains("deep-1"));
        assert!(!c.as_str().contains("deep-2"));
        assert_eq!(c.as_str().matches(REDACTED).count(), 2);
    }

    #[test]
    fn invalid_json_is_an_error_not_a_guess() {
        let err = redact_and_canonicalize("{\"a\": 1}\nnot json", &[]).unwrap_err();
        assert_eq!(err.line, 1);
    }

    #[test]
    fn digest_is_lowercase_hex_of_expected_length() {
        let c = redact_and_canonicalize("{\"a\": 1}", &[]).unwrap();
        let d = sha256_digest(&c);
        assert_eq!(d.as_hex().len(), 64);
        assert!(
            d.as_hex()
                .chars()
                .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
        );
    }
}
