//! Seat-state mapping for CLI adapter lanes.
//!
//! `DENIED` is distinct from `FAILED` and must never be reported as one:
//! a denial is the envelope refusing the request before anything ran, while a
//! failure is the lane breaking after it was allowed to run. `FAILED` always
//! carries a phase.

use serde::{Deserialize, Serialize};

/// Where in the lane a failure happened. `FAILED` never travels without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailurePhase {
    /// The child process could not be started.
    Spawn,
    /// The stream broke while events were being read.
    Stream,
    /// A line could not be parsed. Never guess at unknown shapes.
    Parse,
    /// The child exited non-zero (or was killed by a signal).
    Exit,
    /// The lane's deadline elapsed. No fallback follows.
    Timeout,
}

/// The seat-state set a CLI adapter lane reports terminal (and progress)
/// states in.
///
/// Serialized with a `state` tag in SCREAMING_SNAKE_CASE, so `DENIED` and
/// `FAILED` are distinct on the wire as well as in the type system.
///
/// `QUOTA_EXHAUSTED` must not be inferred: until the stop-reason value space
/// distinguishes quota exhaustion from auth failure, report
/// `FAILED { raw_reason }` instead and say why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SeatState {
    /// Child spawn requested.
    Starting,
    /// First parseable line observed.
    Ready,
    /// Deltas flowing.
    Working,
    /// Exit 0 with a terminal assistant object.
    Completed,
    /// Non-zero exit, unparseable line, spawn error, or timeout — with the
    /// phase it happened in and, when available, the raw reason verbatim.
    Failed {
        phase: FailurePhase,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        raw_reason: Option<String>,
    },
    /// A login-required signal was observed.
    AuthRequired,
    /// Envelope refusal, before anything ran. Never reported as `FAILED`.
    Denied,
    /// Cancel path.
    Cancelled,
    /// Only on a signal distinguishable from auth failure; otherwise use
    /// `Failed` with the raw reason.
    QuotaExhausted,
}

impl SeatState {
    /// Terminal mapping for a child exit: 0 completes the lane, anything
    /// else (including signal death, `code = None`) fails it in the `Exit`
    /// phase with the raw code recorded.
    pub fn from_exit_code(code: Option<i32>) -> Self {
        match code {
            Some(0) => Self::Completed,
            Some(n) => Self::Failed {
                phase: FailurePhase::Exit,
                raw_reason: Some(format!("exit code {n}")),
            },
            None => Self::Failed {
                phase: FailurePhase::Exit,
                raw_reason: Some("terminated by signal".to_string()),
            },
        }
    }

    /// A failure with its phase and the raw reason verbatim. Use this — not
    /// `QuotaExhausted` — whenever quota exhaustion cannot be distinguished
    /// from auth failure.
    pub fn failed(phase: FailurePhase, raw_reason: impl Into<String>) -> Self {
        Self::Failed {
            phase,
            raw_reason: Some(raw_reason.into()),
        }
    }

    /// True only for envelope refusal.
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied)
    }

    /// True only for `Failed { .. }`.
    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }

    /// True when the lane will make no further progress.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed { .. }
                | Self::AuthRequired
                | Self::Denied
                | Self::Cancelled
                | Self::QuotaExhausted
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_zero_completes_nonzero_fails_with_phase() {
        assert_eq!(SeatState::from_exit_code(Some(0)), SeatState::Completed);
        let failed = SeatState::from_exit_code(Some(3));
        assert!(matches!(
            failed,
            SeatState::Failed {
                phase: FailurePhase::Exit,
                ..
            }
        ));
        let killed = SeatState::from_exit_code(None);
        assert!(killed.is_failed());
    }

    #[test]
    fn denied_and_failed_are_disjoint_predicates() {
        let denied = SeatState::Denied;
        let failed = SeatState::failed(FailurePhase::Parse, "unknown line shape");
        assert!(denied.is_denied() && !denied.is_failed());
        assert!(failed.is_failed() && !failed.is_denied());
    }
}
