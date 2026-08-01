//! Shared substrate for local-subscription CLI provider adapters.
//!
//! This crate is the common layer that CLI-driving provider adapters build
//! on. It owns exactly five concerns:
//!
//! - **Redact-then-canonicalize** ([`redact::redact_and_canonicalize`]):
//!   JSON lines with run-varying identifiers replaced by the literal
//!   `"<redacted>"`, keys sorted, no trailing whitespace.
//! - **Digest** ([`redact::sha256_digest`]): SHA-256 computed over the
//!   redacted canonical form only. The type system enforces this — the digest
//!   function accepts only a [`redact::RedactedCanonical`], which can only be
//!   produced by the redactor. Raw bytes cannot be digested.
//! - **Seat-state mapping** ([`state::SeatState`]): the terminal-state set,
//!   with `DENIED` distinct from `FAILED` and `FAILED` always carrying a
//!   phase.
//! - **Single-attempt policy** ([`attempt::AttemptPolicy`]): retry count is
//!   exactly 1; no fallback provider, no fallback model, no API-key fallback.
//! - **Child-environment construction** ([`child_env::ChildEnv`]): explicit
//!   allowlist only, never inheritance, with credential-shaped keys refused
//!   even when allowlisted.
//!
//! plus the structured result the Lab consumes
//! ([`result::CliInvocationResult`]).
//!
//! Architectural boundary: *the adapter emits; the Lab records.* Redaction
//! happens here because raw bytes must never leave the adapter. Receipt
//! writing stays in the Lab, which owns the hash-chained ledger. This crate
//! deliberately contains no receipt writer, no ledger, no hash chain, no
//! provider-specific code, no process spawning, and no network access.

pub mod attempt;
pub mod child_env;
pub mod credential;
pub mod redact;
pub mod result;
pub mod state;

pub use attempt::{AttemptPolicy, run_attempts, run_attempts_async};
pub use child_env::{ChildEnv, is_credential_key};
pub use credential::{CredentialRefused, require_subscription_credential};
pub use redact::{
    CanonicalizeError, REDACTED, RedactedCanonical, Sha256Digest, redact_and_canonicalize,
    sha256_digest,
};
pub use result::{
    AuthAttestation, CliInvocationResult, STDERR_EXCERPT_MAX_BYTES, redact_prompt_in_command,
    truncate_excerpt,
};
pub use state::{FailurePhase, SeatState};
