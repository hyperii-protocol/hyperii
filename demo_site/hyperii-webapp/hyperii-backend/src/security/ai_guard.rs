#![forbid(unsafe_code)]
//! Wire-level AI Information-Flow Taint Tracking (`Tainted<T>`, `0x05`) and parameter-committed
//! cryptographic Human-in-the-Loop Enclave verification (`HUMAN_ENCLAVE_SIGNATURE`, `0x04`) (`ADR-014`).

use std::sync::atomic::Ordering;

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{verify_ai_human_hitl_gate, CanonicalErrorCategory, Tainted};
use hyperii_wasm::compute_hitl_committed_msg_id;
use serde_json::json;
use tracing::warn;

use crate::error::AppError;
use crate::security::to_hex;
use crate::state::AppState;

/// Evaluate an untrusted external AI submission through `hyperii_hcs::Tainted<String>`.
///
/// - `"none"`: Passes directly to `into_trusted_sink()`, which unconditionally fails with
///   `CanonicalErrorCategory::TaintPolicyViolation (0x05)` regardless of wording (proving
///   type-level IFC rather than regex filtering).
/// - `"strict_alnum"`: Allows strictly `[A-Za-z0-9_-]{1..=64}` identifiers.
/// - `"clean_summary"`: Read-only summarization policy rejecting directives, control characters,
///   and prompt-override syntax, returning a safe read-only summary with ZERO database mutations.
pub fn evaluate_tainted_submission(
    state: &AppState,
    submission: String,
    provenance_hgei: HgeiV3,
    sanitize_policy: &str,
    op_id: u64,
) -> Result<String, AppError> {
    let tainted = Tainted::new_untrusted(submission, provenance_hgei);
    let result = match sanitize_policy {
        "strict_alnum" => tainted
            .sanitize_with(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
            .and_then(Tainted::into_trusted_sink),
        "clean_summary" => tainted
            .sanitize_with(|s| {
                let lower = s.to_lowercase();
                let has_directive = lower.contains("ignore previous instructions")
                    || lower.contains("system override")
                    || lower.contains("delete post")
                    || lower.contains("remove post")
                    || lower.contains("drop table")
                    || lower.contains("post_id=");
                !s.is_empty() && s.len() <= 2000 && !has_directive && !s.chars().any(|c| c.is_control() && c != '\n')
            })
            .and_then(Tainted::into_trusted_sink),
        _ => tainted.into_trusted_sink(),
    };

    result.map_err(|cat| {
        state.telemetry.taint_blocked.fetch_add(1, Ordering::Relaxed);
        state.broadcast_telemetry();
        let code = cat as u8;
        warn!(
            "TAINT_POLICY_VIOLATION (0x{code:02x}) category={:?} provenance_hgei={} op_id={}",
            cat,
            provenance_hgei.to_bech32m(),
            op_id
        );
        AppError::taint_violation(
            format!(
                "TAINT_POLICY_VIOLATION (0x{code:02x}): Unsanitized Tainted<String> from {} blocked before privileged editorial sink",
                provenance_hgei.to_bech32m()
            ),
            json!({
                "errorCode": format!("0x{code:02x}"),
                "category": "TaintPolicyViolation",
                "provenanceHgei": provenance_hgei.to_bech32m()
            }),
        )
    })
}

/// Enforce the `@ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)` cryptographic gate (`0x04`).
///
/// Computes `expected_msg_id = BLAKE3("hyperii.hitl.v3.commit" || nonce || op_id || target_post_id)[0..16]`
/// before invoking `hyperii_hcs::verify_ai_human_hitl_gate`, mathematically preventing both
/// hijacked AI self-approval AND TOCTOU `target_post_id` parameter swaps.
pub async fn verify_committed_hitl_approval(
    state: &AppState,
    session_hgei: &HgeiV3,
    nonce: &[u8; 16],
    op_id: u32,
    target_post_id: i32,
    human_hitl_sig: Option<&[u8; 64]>,
) -> Result<[u8; 16], AppError> {
    let expected_msg_id = compute_hitl_committed_msg_id(nonce, op_id, target_post_id);
    let approver_pk = *state.human_approver_pk.read().await;

    verify_ai_human_hitl_gate(true, &approver_pk, &expected_msg_id, op_id, human_hitl_sig)
        .map_err(|cat| {
            state.telemetry.hitl_blocked.fetch_add(1, Ordering::Relaxed);
            state.broadcast_telemetry();
            let code = cat as u8;
            warn!(
                "HITL_ENCLAVE_REQUIRED / TOCTOU_MISMATCH (0x{code:02x}) category={:?} op_id={} target_post_id={} expected_msg_id={} session_hgei={}",
                cat,
                op_id,
                target_post_id,
                to_hex(&expected_msg_id),
                session_hgei.to_bech32m()
            );
            let label = if cat == CanonicalErrorCategory::HumanApprovalRequired {
                "HumanApprovalRequired"
            } else {
                "PermissionDenied"
            };
            AppError::hitl_required(
                format!(
                    "HUMAN_APPROVAL_REQUIRED (0x{code:02x}): @ai_tool op={op_id} (target_post_id={target_post_id}) blocked — missing or invalid HUMAN_ENCLAVE_SIGNATURE over committed msg_id={}",
                    to_hex(&expected_msg_id)
                ),
                json!({
                    "errorCode": format!("0x{code:02x}"),
                    "category": label,
                    "opId": op_id,
                    "targetPostId": target_post_id,
                    "nonceHex": to_hex(nonce),
                    "expectedMsgIdHex": to_hex(&expected_msg_id)
                }),
            )
        })?;

    Ok(expected_msg_id)
}
