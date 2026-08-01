//! Work Package A.1 acceptance tests — fixtures only, no CLI invoked, no
//! network, no subscription usage. Case numbers match
//! `docs/workorders/JCODE-CLI-ADAPTER-INSTALLER-WORKPACKAGE-v0.1.md` §A.1.

use jcode_provider_cli_common::{
    AttemptPolicy, AuthAttestation, ChildEnv, CliInvocationResult, CredentialRefused, FailurePhase,
    REDACTED, SeatState, redact_and_canonicalize, require_subscription_credential, run_attempts,
    run_attempts_async, sha256_digest,
};
use jcode_provider_core::CredentialMode;

const RUN_VARYING_KEYS: &[&str] = &["session_id", "request_id"];

fn fixture_stream(session_id: &str, request_id: &str) -> String {
    format!(
        concat!(
            "{{\"role\": \"assistant\", \"content\": \"hello from fixture\"}}\n",
            "{{\"role\": \"meta\", \"type\": \"session.resume_hint\", ",
            "\"session_id\": \"{sid}\", \"command\": \"resume\", \"content\": \"\"}}\n",
            "{{\"usage\": {{\"input\": 10, \"output\": 4}}, \"request_id\": \"{rid}\", ",
            "\"stopReason\": \"end_turn\"}}\n"
        ),
        sid = session_id,
        rid = request_id,
    )
}

/// Case 1: digest is stable across two inputs differing only in run-varying
/// ids.
#[test]
fn case_1_digest_stable_across_run_varying_ids() {
    let run_a = fixture_stream("sess-aaaa-1111", "req-0001");
    let run_b = fixture_stream("sess-bbbb-2222", "req-0002");
    assert_ne!(
        run_a, run_b,
        "fixtures must actually differ before redaction"
    );

    let canon_a = redact_and_canonicalize(&run_a, RUN_VARYING_KEYS).unwrap();
    let canon_b = redact_and_canonicalize(&run_b, RUN_VARYING_KEYS).unwrap();
    assert_eq!(sha256_digest(&canon_a), sha256_digest(&canon_b));

    // Sanity: a real content difference must change the digest.
    let run_c = run_a.replace("hello from fixture", "different content");
    let canon_c = redact_and_canonicalize(&run_c, RUN_VARYING_KEYS).unwrap();
    assert_ne!(sha256_digest(&canon_a), sha256_digest(&canon_c));
}

/// Case 2: redaction removes every run-varying id from canonical output.
#[test]
fn case_2_redaction_removes_every_run_varying_id() {
    let raw = fixture_stream("sess-cccc-3333", "req-0003");
    let canon = redact_and_canonicalize(&raw, RUN_VARYING_KEYS).unwrap();

    assert!(!canon.as_str().contains("sess-cccc-3333"));
    assert!(!canon.as_str().contains("req-0003"));
    assert_eq!(
        canon.as_str().matches(REDACTED).count(),
        2,
        "both run-varying values must be replaced with the literal"
    );
    // Canonical form invariants: sorted keys, no trailing whitespace.
    for line in canon.as_str().lines() {
        assert_eq!(line, line.trim_end());
    }
}

/// Case 3: construction under `CredentialMode::ApiKey` → refused, not
/// defaulted.
#[test]
fn case_3_api_key_mode_is_refused_not_defaulted() {
    assert_eq!(
        require_subscription_credential(CredentialMode::ApiKey),
        Err(CredentialRefused::ApiKeyMode),
        "ApiKey must be refused with an error, never resolved to a credential"
    );
    // Auto would permit API-key fallback, so it is refused too — only an
    // explicit OAuth pin constructs.
    assert!(require_subscription_credential(CredentialMode::Auto).is_err());
    assert!(require_subscription_credential(CredentialMode::OAuth).is_ok());
}

/// Case 4: fake `KIMI_API_KEY` / `MOONSHOT_API_KEY` / `XAI_API_KEY` in the
/// parent → absent from the constructed child env, even when allowlisted.
#[test]
fn case_4_provider_api_keys_absent_from_child_env() {
    let parent: Vec<(String, String)> = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("KIMI_API_KEY".to_string(), "fake-kimi-key".to_string()),
        (
            "MOONSHOT_API_KEY".to_string(),
            "fake-moonshot-key".to_string(),
        ),
        ("XAI_API_KEY".to_string(), "fake-xai-key".to_string()),
    ];
    // Deliberately allowlist the credential keys: the credential guard, not
    // the allowlist, must be what keeps them out.
    let child = ChildEnv::from_allowlist(
        parent,
        &["PATH", "KIMI_API_KEY", "MOONSHOT_API_KEY", "XAI_API_KEY"],
    );

    assert!(!child.contains("KIMI_API_KEY"));
    assert!(!child.contains("MOONSHOT_API_KEY"));
    assert!(!child.contains("XAI_API_KEY"));
    assert_eq!(child.get("PATH"), Some("/usr/bin"));
    assert!(!child.key_material_present());
    for (_, value) in child.iter() {
        assert!(!value.contains("fake-"), "no fake key value may leak");
    }
}

/// Case 5: parent-held signing key → absent from child env.
#[test]
fn case_5_signing_key_absent_from_child_env() {
    let parent: Vec<(String, String)> = vec![
        ("TERM".to_string(), "xterm-256color".to_string()),
        (
            "RELEASE_SIGNING_KEY".to_string(),
            "fake-signing-material".to_string(),
        ),
        (
            "LAB_PRIVATE_KEY".to_string(),
            "fake-private-material".to_string(),
        ),
    ];
    let child =
        ChildEnv::from_allowlist(parent, &["TERM", "RELEASE_SIGNING_KEY", "LAB_PRIVATE_KEY"]);

    assert!(!child.contains("RELEASE_SIGNING_KEY"));
    assert!(!child.contains("LAB_PRIVATE_KEY"));
    assert_eq!(child.len(), 1);
    assert!(!child.key_material_present());
}

/// Case 6: `DENIED` never serializes as `FAILED`.
#[test]
fn case_6_denied_never_serializes_as_failed() {
    let denied_json = serde_json::to_string(&SeatState::Denied).unwrap();
    assert_eq!(denied_json, "{\"state\":\"DENIED\"}");
    assert!(!denied_json.contains("FAILED"));

    let failed_json =
        serde_json::to_string(&SeatState::failed(FailurePhase::Exit, "exit code 1")).unwrap();
    assert!(failed_json.contains("\"state\":\"FAILED\""));
    assert!(!failed_json.contains("DENIED"));

    // The distinction survives inside the emitted structured result too.
    let result = CliInvocationResult {
        provider: "fixture".to_string(),
        auth_attestation: AuthAttestation::NoneAvailable,
        key_material_present: false,
        command: vec!["fixture-cli".to_string()],
        model: None,
        cwd: None,
        input_digest: None,
        output_digest: None,
        started_at: chrono::Utc::now(),
        ended_at: None,
        duration_ms: None,
        exit_status: None,
        stderr: None,
        state: SeatState::Denied,
        founder_flags: Vec::new(),
    };
    let result_json = serde_json::to_string(&result).unwrap();
    assert!(result_json.contains("\"state\":\"DENIED\""));
    assert!(!result_json.contains("FAILED"));
    assert!(result_json.contains("\"authAttestation\":\"NONE_AVAILABLE\""));
}

/// Case 7: retry policy is exactly 1 attempt.
#[test]
fn case_7_retry_policy_is_exactly_one_attempt() {
    let policy = AttemptPolicy::single_attempt();
    assert_eq!(policy.max_attempts(), 1);
    assert_eq!(policy.fallback_provider(), None);
    assert_eq!(policy.fallback_model(), None);
    assert!(!policy.allows_api_key_fallback());

    let mut calls = 0u32;
    let outcome: Result<(), &str> = run_attempts(&policy, |_| {
        calls += 1;
        Err("simulated spawn failure")
    });
    assert_eq!(outcome, Err("simulated spawn failure"));
    assert_eq!(calls, 1, "a failing operation must run exactly once");
}

/// Case 7 (async form): the async executor also makes exactly one attempt.
#[tokio::test]
async fn case_7_async_retry_policy_is_exactly_one_attempt() {
    let policy = AttemptPolicy::single_attempt();
    let mut calls = 0u32;
    let outcome: Result<(), &str> = run_attempts_async(&policy, |_| {
        calls += 1;
        async { Err("simulated timeout") }
    })
    .await;
    assert_eq!(outcome, Err("simulated timeout"));
    assert_eq!(calls, 1);
}
