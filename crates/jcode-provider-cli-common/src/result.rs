//! The structured result an adapter emits and the Lab consumes.
//!
//! The adapter emits; the Lab records. This type is the emission — receipt
//! writing, the ledger, and the hash chain live in the Lab and are
//! deliberately absent here.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::redact::{REDACTED, Sha256Digest};
use crate::state::SeatState;

/// Default cap for the captured stderr excerpt.
pub const STDERR_EXCERPT_MAX_BYTES: usize = 4096;

/// Per-call auth attestation. Neither Kimi nor Grok carries an auth field in
/// its per-call protocol, so no CLI lane may claim more than
/// `NONE_AVAILABLE`; the subscription claim rests on separate, weaker facts
/// recorded on their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthAttestation {
    /// The per-call protocol carries no auth field. Must not satisfy any
    /// check that requires attested subscription.
    NoneAvailable,
}

/// One CLI invocation, structured for the Lab. Field names match the receipt
/// schema (camelCase on the wire). Never carries tokens, keys, cookies,
/// config file contents, or a raw `session_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliInvocationResult {
    /// Adapter constant, e.g. `kimi` or `grok`.
    pub provider: String,
    pub auth_attestation: AuthAttestation,
    /// From the constructed child env; must be `false`.
    pub key_material_present: bool,
    /// Argument vector, redacted of prompt text.
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cwd: Option<String>,
    /// SHA-256 over the canonical redacted input.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub input_digest: Option<Sha256Digest>,
    /// SHA-256 over the canonical redacted output.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub output_digest: Option<Sha256Digest>,
    /// Wall clock.
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ended_at: Option<DateTime<Utc>>,
    /// Monotonic duration, when the invocation ended.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exit_status: Option<i32>,
    /// Captured stderr, truncated to [`STDERR_EXCERPT_MAX_BYTES`]; never
    /// credential material.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub stderr: Option<String>,
    /// Seat state, flattened so `state` is a top-level field and `DENIED`
    /// stays distinct from `FAILED` on the wire.
    #[serde(flatten)]
    pub state: SeatState,
    /// Conditions the founder must see rather than have pass silently (e.g.
    /// a non-zero cost field on a subscription-only route).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub founder_flags: Vec<String>,
}

/// Replace every occurrence of the prompt text in an argument vector with
/// the redaction literal, so a command line can be recorded without the
/// prompt it carried.
pub fn redact_prompt_in_command(command: &[String], prompt: &str) -> Vec<String> {
    command
        .iter()
        .map(|arg| {
            if !prompt.is_empty() && arg.contains(prompt) {
                arg.replace(prompt, REDACTED)
            } else {
                arg.clone()
            }
        })
        .collect()
}

/// Truncate an excerpt to at most `max_bytes`, respecting char boundaries.
pub fn truncate_excerpt(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_text_is_redacted_from_command() {
        let command = vec![
            "kimi".to_string(),
            "-p".to_string(),
            "summarize the fixture".to_string(),
            "--output-format".to_string(),
            "stream-json".to_string(),
        ];
        let redacted = redact_prompt_in_command(&command, "summarize the fixture");
        assert!(!redacted.iter().any(|a| a.contains("summarize")));
        assert_eq!(redacted[2], REDACTED);
        assert_eq!(redacted[0], "kimi");
    }

    #[test]
    fn truncation_respects_char_boundaries() {
        let text = "abé".repeat(2000);
        let out = truncate_excerpt(&text, STDERR_EXCERPT_MAX_BYTES);
        assert!(out.len() <= STDERR_EXCERPT_MAX_BYTES);
        assert!(text.starts_with(&out));
    }

    #[test]
    fn auth_attestation_serializes_as_none_available() {
        let json = serde_json::to_string(&AuthAttestation::NoneAvailable).unwrap();
        assert_eq!(json, "\"NONE_AVAILABLE\"");
    }
}
