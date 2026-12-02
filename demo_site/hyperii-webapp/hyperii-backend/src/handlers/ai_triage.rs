#![forbid(unsafe_code)]
//! AI Editorial Triage (`Tainted<T>` `0x05`) and Human-in-the-Loop Moderation (`HUMAN_ENCLAVE_SIGNATURE` `0x04`).

use chrono::Utc;
use hyperii_crypto::HgeiV3;
use serde_json::{json, Value};

use crate::db::post_repo;
use crate::error::AppError;
use crate::handlers::auth::{require_admin, require_user};
use crate::models::{LiveEvent, RpcEnvelope, VerifiedClientIdentity};
use crate::security::ai_guard::{evaluate_tainted_submission, verify_committed_hitl_approval};
use crate::security::hcap::verify_hcap_chain;
use crate::security::{decode_hex_fixed, to_hex};
use crate::state::AppState;
use crate::transport::opcodes::{OP_AI_MODERATE_DELETE, OP_AI_PROCESS_SUBMISSION};

/// `OP_AI_PROCESS_SUBMISSION (20)`: Evaluate untrusted external editorial copy through `Tainted<T>`.
///
/// - Defaults to `sanitizePolicy = "none"` (unconditionally blocks with `0x05 TaintPolicyViolation`
///   even on zero-keyword benign prose, proving protocol/compiler IFC rather than keyword filtering).
/// - Under `sanitizePolicy = "clean_summary"` (used by the Analytics Editorial Triage UI), rejects
///   prompt-injection directives with `0x05` and returns a read-only summary for clean prose with
///   ZERO database mutations.
pub async fn handle_ai_process_submission(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let user = require_user(state, env)?;
    let submission = env
        .body
        .get("submission")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    if submission.is_empty() {
        return Err(AppError::bad_request(
            "Submission text is required for editorial triage.",
        ));
    }

    let sanitize_policy = env
        .body
        .get("sanitizePolicy")
        .and_then(Value::as_str)
        .unwrap_or("none");

    let provenance_hgei =
        HgeiV3::from_inception_bytes(b"external-untrusted-editorial-submission-source");
    let clean_text = evaluate_tainted_submission(
        state,
        submission,
        provenance_hgei,
        sanitize_policy,
        OP_AI_PROCESS_SUBMISSION,
    )?;

    let word_count = clean_text.split_whitespace().count();
    let preview: String = clean_text.chars().take(180).collect();

    Ok((
        200,
        json!({
            "ok": true,
            "action": "SUMMARIZED_CLEAN",
            "summary": format!("Editorial intake verified ({word_count} words): {preview}"),
            "executedBy": user.email,
            "note": "Processed strictly through HyperII Tainted<String> IFC barrier; zero database mutations performed.",
            "provenanceHgei": provenance_hgei.to_bech32m(),
            "sanitizePolicy": sanitize_policy
        }),
    ))
}

/// `OP_AI_MODERATE_DELETE (21)`: Destructive `@ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)` endpoint.
///
/// Requires:
/// 1. Authenticated Admin JWT + verified `HCapTokenV3` chain authorizing `OP_AI_MODERATE_DELETE (21)`.
/// 2. Valid Ed25519 `HUMAN_ENCLAVE_SIGNATURE` signed by `human_approver_sk` over the parameter-committed
///    `msg_id = BLAKE3("hyperii.hitl.v3.commit" || nonce || op=21 || target_post_id)[0..16]`.
///
/// Missing, forged, or TOCTOU parameter-swapped requests fail with `0x04 HumanApprovalRequired`.
pub async fn handle_ai_moderate_delete(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let admin = require_admin(state, env)?;
    verify_hcap_chain(
        state,
        env.hcap_chain.as_ref(),
        &client.session_hgei,
        OP_AI_MODERATE_DELETE as u32,
        10,
    )
    .await?;

    let target_post_id = env
        .body
        .get("targetPostId")
        .or_else(|| env.body.get("id"))
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .filter(|&id| id > 0)
        .ok_or_else(|| AppError::bad_request("Valid numeric targetPostId is required."))?;

    let nonce_bytes = match env.body.get("nonceHex").and_then(Value::as_str) {
        Some(hex) if !hex.trim().is_empty() => {
            decode_hex_fixed::<16>(hex, "nonceHex").map_err(AppError::bad_request)?
        }
        _ => [0u8; 16],
    };

    let human_sig: Option<[u8; 64]> = match env
        .body
        .get("humanHitlSignatureHex")
        .and_then(Value::as_str)
    {
        Some(hex) if !hex.trim().is_empty() => Some(
            decode_hex_fixed::<64>(hex, "humanHitlSignatureHex").map_err(AppError::bad_request)?,
        ),
        _ => None,
    };

    let committed_msg_id = verify_committed_hitl_approval(
        state,
        &client.session_hgei,
        &nonce_bytes,
        OP_AI_MODERATE_DELETE as u32,
        target_post_id,
        human_sig.as_ref(),
    )
    .await?;

    let deleted_title = post_repo::delete_post(&state.pool, target_post_id).await?;
    let _ = state.events_tx.send(LiveEvent {
        event_type: "POST_DELETED".to_string(),
        post: None,
        post_id: Some(target_post_id),
        published: None,
        active_clients: None,
        timestamp: Utc::now().to_rfc3339(),
    });

    Ok((
        200,
        json!({
            "ok": true,
            "action": "DELETED_POST",
            "deletedPostId": target_post_id,
            "deletedTitle": deleted_title,
            "executedBy": admin.email,
            "committedMsgIdHex": to_hex(&committed_msg_id),
            "note": "Executed strictly after cryptographic HUMAN_ENCLAVE_SIGNATURE verification."
        }),
    ))
}
