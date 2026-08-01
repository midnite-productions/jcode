//! Single-attempt execution policy.
//!
//! The reference HTTP providers retry with backoff; CLI adapter lanes must
//! not. A timeout or failure stops the lane: no second attempt, no fallback
//! provider, no fallback model, no API-key fallback.

/// Attempt policy for a CLI adapter lane. The only constructor is
/// [`AttemptPolicy::single_attempt`], and there are no setters, so every
/// policy in existence allows exactly one attempt and no fallback of any
/// kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptPolicy {
    max_attempts: u32,
}

impl AttemptPolicy {
    /// Exactly one attempt. This is the only way to build a policy.
    pub const fn single_attempt() -> Self {
        Self { max_attempts: 1 }
    }

    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// There is never a fallback provider.
    pub const fn fallback_provider(&self) -> Option<&'static str> {
        None
    }

    /// There is never a fallback model.
    pub const fn fallback_model(&self) -> Option<&'static str> {
        None
    }

    /// Failure never falls through to an API key.
    pub const fn allows_api_key_fallback(&self) -> bool {
        false
    }
}

impl Default for AttemptPolicy {
    fn default() -> Self {
        Self::single_attempt()
    }
}

/// Run `op` under `policy`. With the single-attempt policy the operation
/// runs exactly once; its first error is final and is returned as-is.
pub fn run_attempts<T, E>(
    policy: &AttemptPolicy,
    mut op: impl FnMut(u32) -> Result<T, E>,
) -> Result<T, E> {
    let mut last_err = None;
    for attempt in 1..=policy.max_attempts() {
        match op(attempt) {
            Ok(value) => return Ok(value),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.expect("max_attempts is at least 1"))
}

/// Async form of [`run_attempts`], for adapters whose operation is a future.
pub async fn run_attempts_async<T, E, F, Fut>(policy: &AttemptPolicy, mut op: F) -> Result<T, E>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut last_err = None;
    for attempt in 1..=policy.max_attempts() {
        match op(attempt).await {
            Ok(value) => return Ok(value),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.expect("max_attempts is at least 1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_returns_value_from_single_invocation() {
        let mut calls = 0u32;
        let out: Result<u32, ()> = run_attempts(&AttemptPolicy::single_attempt(), |attempt| {
            calls += 1;
            Ok(attempt)
        });
        assert_eq!(out, Ok(1));
        assert_eq!(calls, 1);
    }

    #[test]
    fn default_policy_is_single_attempt() {
        assert_eq!(AttemptPolicy::default(), AttemptPolicy::single_attempt());
    }
}
