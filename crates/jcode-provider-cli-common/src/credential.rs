//! Credential-mode gate: subscription (OAuth) only, refused — not defaulted —
//! for anything else.

use jcode_provider_core::{CredentialMode, ResolvedCredential};

/// Why construction was refused. Refusal is an error the caller sees, never
/// a silent fallback to another credential route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialRefused {
    /// `CredentialMode::ApiKey` is never accepted by a CLI adapter lane.
    ApiKeyMode,
    /// `CredentialMode::Auto` means "prefer OAuth, fall back to an API key";
    /// that fallback is forbidden, so `Auto` is refused rather than
    /// defaulted to OAuth. Pin the mode explicitly.
    AutoMode,
}

impl std::fmt::Display for CredentialRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ApiKeyMode => write!(
                f,
                "CLI adapter refuses CredentialMode::ApiKey: subscription (OAuth) only, no API-key route"
            ),
            Self::AutoMode => write!(
                f,
                "CLI adapter refuses CredentialMode::Auto: it permits API-key fallback; pin CredentialMode::OAuth explicitly"
            ),
        }
    }
}

impl std::error::Error for CredentialRefused {}

/// Gate a lane's credential mode. Only an explicit `CredentialMode::OAuth`
/// passes, resolving to [`ResolvedCredential::Oauth`]. `ApiKey` and `Auto`
/// are refused with a [`CredentialRefused`] error — never defaulted.
pub fn require_subscription_credential(
    mode: CredentialMode,
) -> Result<ResolvedCredential, CredentialRefused> {
    match mode {
        CredentialMode::OAuth => Ok(ResolvedCredential::Oauth),
        CredentialMode::ApiKey => Err(CredentialRefused::ApiKeyMode),
        CredentialMode::Auto => Err(CredentialRefused::AutoMode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_resolves_to_subscription() {
        let resolved = require_subscription_credential(CredentialMode::OAuth).unwrap();
        assert_eq!(resolved, ResolvedCredential::Oauth);
        assert!(resolved.is_subscription());
    }

    #[test]
    fn auto_is_refused_not_defaulted() {
        assert_eq!(
            require_subscription_credential(CredentialMode::Auto),
            Err(CredentialRefused::AutoMode)
        );
    }
}
