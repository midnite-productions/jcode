//! Explicit child-environment construction: allowlist only, never
//! inheritance.
//!
//! A child process built from a [`ChildEnv`] sees exactly the allowlisted
//! variables and nothing else. Credential-shaped keys are refused even when
//! they appear on the allowlist, so a mistaken allowlist entry cannot leak
//! key material into a vendor CLI.

use std::collections::BTreeMap;

/// Uppercased substrings that mark a variable name as credential material.
/// A key containing any of these is never copied into a child environment,
/// allowlisted or not.
pub const CREDENTIAL_KEY_MARKERS: &[&str] = &[
    "API_KEY",
    "APIKEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "SIGNING_KEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "AUTH",
    "COOKIE",
];

/// True when a variable name looks like credential material (case-insensitive
/// marker match).
pub fn is_credential_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    CREDENTIAL_KEY_MARKERS
        .iter()
        .any(|marker| upper.contains(marker))
}

/// An explicitly constructed child environment. There is no constructor that
/// inherits the parent environment wholesale.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChildEnv {
    vars: BTreeMap<String, String>,
}

impl ChildEnv {
    /// Build from an explicit parent snapshot and an allowlist. A parent
    /// variable is copied iff its name is on the allowlist **and** it is not
    /// credential-shaped ([`is_credential_key`]).
    pub fn from_allowlist(
        parent: impl IntoIterator<Item = (String, String)>,
        allowlist: &[&str],
    ) -> Self {
        let vars = parent
            .into_iter()
            .filter(|(key, _)| allowlist.contains(&key.as_str()) && !is_credential_key(key))
            .collect();
        Self { vars }
    }

    /// Convenience over [`Self::from_allowlist`] with the live process
    /// environment as the parent snapshot. Still allowlist-only.
    pub fn from_parent_process(allowlist: &[&str]) -> Self {
        Self::from_allowlist(std::env::vars(), allowlist)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.vars.contains_key(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn len(&self) -> usize {
        self.vars.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
    }

    /// Whether any constructed variable is credential-shaped. By
    /// construction this is `false`; it exists so each invocation can verify
    /// and report `keyMaterialPresent` rather than assert it.
    pub fn key_material_present(&self) -> bool {
        self.vars.keys().any(|key| is_credential_key(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parent(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn only_allowlisted_keys_are_copied() {
        let env = ChildEnv::from_allowlist(
            parent(&[("PATH", "/usr/bin"), ("HOME", "/home/x"), ("TERM", "xterm")]),
            &["PATH", "TERM"],
        );
        assert_eq!(env.get("PATH"), Some("/usr/bin"));
        assert_eq!(env.get("TERM"), Some("xterm"));
        assert!(!env.contains("HOME"));
        assert_eq!(env.len(), 2);
    }

    #[test]
    fn nothing_is_inherited_without_an_allowlist() {
        let env = ChildEnv::from_allowlist(parent(&[("PATH", "/usr/bin")]), &[]);
        assert!(env.is_empty());
    }

    #[test]
    fn credential_markers_match_case_insensitively() {
        assert!(is_credential_key("XAI_API_KEY"));
        assert!(is_credential_key("github_token"));
        assert!(is_credential_key("Release_Signing_Key"));
        assert!(!is_credential_key("PATH"));
        assert!(!is_credential_key("JCODE_KIMI_CLI_PATH"));
    }
}
