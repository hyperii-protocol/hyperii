#![forbid(unsafe_code)]
//! Holder-of-Key `HCapTokenV3` capability minting, offline delegation chain verification,
//! and O(1) zero-false-positive `CascadingBloomFilter` (`CCBF`) revocation (`ADR-319`).
//!
//! Defeats stolen-credential replay, confused-deputy privilege escalation, and delayed revocation:
//! - Root tokens are bound to the caller's cryptographically verified `session_hgei`.
//! - Delegated child tokens are minted strictly offline in browser WASM (`HCapTokenV3::attenuate`).
//! - Verification checks Ed25519 signatures, self-certifying parent `HgeiV3` key derivation,
//!   monotonic narrowing (`allowed_ops`, `max_cost_budget`, `grant_expiry_utc_s`, `target_service_hgei`),
//!   Holder-of-Key binding, and CCBF revocation across BOTH `root.token_id` and `child.token_id`.

use std::sync::atomic::Ordering;

use hyperii_crypto::{random_bytes_32, HCapTokenV3, HgeiV3};
use hyperii_wasm::{decode_hcap_wire, derive_session_hgei, encode_hcap_wire};
use serde_json::{json, Value};
use tracing::warn;

use crate::error::AppError;
use crate::models::{AuthUser, HcapPresentation, VerifiedClientIdentity};
use crate::security::{decode_hex_fixed, from_hex, now_utc_secs, to_hex};
use crate::state::AppState;
use crate::transport::opcodes::*;

/// Mint a root `HCapTokenV3` cryptographically bound to `client_id.session_hgei`.
pub fn mint_session_hcap(
    state: &AppState,
    user: &AuthUser,
    client_id: &VerifiedClientIdentity,
) -> Value {
    let rand32 = random_bytes_32().unwrap_or([0x42u8; 32]);
    let mut token_id = [0u8; 16];
    token_id.copy_from_slice(&rand32[0..16]);

    let allowed_ops: Vec<u32> = if user.role == "admin" {
        vec![
            OP_POSTS_LIST as u32,
            OP_POSTS_GET as u32,
            OP_POSTS_CREATE as u32,
            OP_POSTS_UPDATE as u32,
            OP_POSTS_DELETE as u32,
            OP_POSTS_EXPORT_STREAM as u32,
            OP_POSTS_EXPORT_CSV as u32,
            OP_BOOKMARKS_LIST as u32,
            OP_BOOKMARKS_ADD as u32,
            OP_BOOKMARKS_REMOVE as u32,
            OP_STATS_OVERVIEW as u32,
            OP_HCAP_REVOKE as u32,
            OP_AI_PROCESS_SUBMISSION as u32,
            OP_AI_MODERATE_DELETE as u32,
            OP_ADMIN_REGISTER_ENCLAVE_PK as u32,
        ]
    } else {
        vec![
            OP_POSTS_LIST as u32,
            OP_POSTS_GET as u32,
            OP_BOOKMARKS_LIST as u32,
            OP_BOOKMARKS_ADD as u32,
            OP_BOOKMARKS_REMOVE as u32,
            OP_STATS_OVERVIEW as u32,
            OP_AI_PROCESS_SUBMISSION as u32,
        ]
    };

    let max_cost_budget = if user.role == "admin" { 1_000 } else { 100 };
    let grant_expiry_utc_s = now_utc_secs() + 12 * 3600;

    let mut token = HCapTokenV3 {
        token_id,
        issuer_hgei: state.service_hgei,
        audience_hgei: client_id.session_hgei,
        target_service_hgei: state.service_hgei,
        allowed_ops: allowed_ops.clone(),
        max_cost_budget,
        grant_expiry_utc_s,
        heartbeat_window_s: 60,
        signature: [0u8; 64],
    };
    token.sign(&state.issuer_sk);
    let wire_hex = to_hex(&encode_hcap_wire(&token));

    json!({
        "chain": [wire_hex],
        "tokenIdHex": to_hex(&token.token_id),
        "issuerHgei": state.server_hgei,
        "audienceHgei": client_id.session_hgei.to_bech32m(),
        "targetServiceHgei": state.server_hgei,
        "parentTransportPkHex": to_hex(&client_id.transport_pk),
        "parentHcapPkHex": to_hex(&client_id.hcap_pk),
        "allowedOps": allowed_ops,
        "maxCostBudget": max_cost_budget,
        "grantExpiryUtcS": grant_expiry_utc_s,
        "heartbeatWindowS": 60
    })
}

/// Verify a length-1 (`[root]`) or length-2 (`[root, child]`) `HCapTokenV3` delegation chain.
///
/// On every rejection, atomically increments `state.telemetry.hcap_rejected`, broadcasts updated
/// P0 telemetry, and emits a structured `HCAP_REJECTED` warning log.
pub async fn verify_hcap_chain(
    state: &AppState,
    presentation: Option<&HcapPresentation>,
    verified_session_hgei: &HgeiV3,
    op_id: u32,
    requested_cost: u64,
) -> Result<HCapTokenV3, AppError> {
    let record_reject = |token_aud: String, err: String| -> AppError {
        state.telemetry.hcap_rejected.fetch_add(1, Ordering::Relaxed);
        state.broadcast_telemetry();
        let lower = err.to_ascii_lowercase();
        let tag = if lower.contains("revoked") || lower.contains("ccbf") {
            "HCAP_REVOKED_CCBF"
        } else if lower.contains("audience") || lower.contains("holder") || lower.contains("hok") {
            "HCAP_HOLDER_MISMATCH"
        } else {
            "HCAP_REJECTED"
        };
        warn!(
            "{tag} session_hgei={} token_audience={} op_id={} error=\"{}\"",
            verified_session_hgei.to_bech32m(),
            token_aud,
            op_id,
            err
        );
        AppError::permission_denied(err)
    };

    let Some(pres) = presentation else {
        return Err(record_reject(
            "none".to_string(),
            "PERMISSION_DENIED: Missing HCapTokenV3 capability chain".to_string(),
        ));
    };

    if pres.chain.is_empty() || pres.chain.len() > 2 {
        return Err(record_reject(
            "invalid".to_string(),
            format!(
                "PERMISSION_DENIED: Invalid HCap delegation chain length ({})",
                pres.chain.len()
            ),
        ));
    }

    let root_bytes = from_hex(&pres.chain[0])
        .map_err(|e| record_reject("malformed".to_string(), format!("PERMISSION_DENIED: {e}")))?;
    let root = decode_hcap_wire(&root_bytes)
        .map_err(|e| record_reject("malformed".to_string(), format!("PERMISSION_DENIED: {e}")))?;

    let now_s = now_utc_secs();
    let ccbf = state.ccbf.read().await;

    // Fast path: length-1 root token directly invokes `verify_authenticated_invocation`
    if pres.chain.len() == 1 {
        root.verify_authenticated_invocation(
            &state.issuer_pk,
            verified_session_hgei,
            &state.service_hgei,
            op_id,
            requested_cost,
            now_s,
            &ccbf,
        )
        .map_err(|e| record_reject(root.audience_hgei.to_bech32m(), e.to_string()))?;
        return Ok(root);
    }

    // Length-2 offline-attenuated chain: [root_token, child_token]
    // 1. Validate root signature, target service, expiry, and parent CCBF revocation
    if !root.verify_signature(&state.issuer_pk) {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Invalid HCapTokenV3 Ed25519 signature".to_string(),
        ));
    }
    if root.target_service_hgei != state.service_hgei {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Target service HGEI mismatch".to_string(),
        ));
    }
    if now_s > root.grant_expiry_utc_s {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Capability token expired".to_string(),
        ));
    }
    if ccbf.is_revoked(&root.token_id) {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Token revoked in CCBF real-time filter".to_string(),
        ));
    }

    // 2. Decode child token & prove parent holder public keys derive `root.audience_hgei`
    let child_bytes = from_hex(&pres.chain[1]).map_err(|e| {
        record_reject(
            "malformed_child".to_string(),
            format!("PERMISSION_DENIED: {e}"),
        )
    })?;
    let child = decode_hcap_wire(&child_bytes).map_err(|e| {
        record_reject(
            "malformed_child".to_string(),
            format!("PERMISSION_DENIED: {e}"),
        )
    })?;

    let parent_tpk_hex = pres.parent_transport_pk_hex.as_deref().ok_or_else(|| {
        record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Missing parent_transport_pk_hex for delegation chain".to_string(),
        )
    })?;
    let parent_hpk_hex = pres.parent_hcap_pk_hex.as_deref().ok_or_else(|| {
        record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Missing parent_hcap_pk_hex for delegation chain".to_string(),
        )
    })?;
    let parent_tpk = decode_hex_fixed::<32>(parent_tpk_hex, "parent_transport_pk").map_err(|e| {
        record_reject(
            child.audience_hgei.to_bech32m(),
            format!("PERMISSION_DENIED: {e}"),
        )
    })?;
    let parent_hpk = decode_hex_fixed::<32>(parent_hpk_hex, "parent_hcap_pk").map_err(|e| {
        record_reject(
            child.audience_hgei.to_bech32m(),
            format!("PERMISSION_DENIED: {e}"),
        )
    })?;

    if derive_session_hgei(&parent_tpk, &parent_hpk) != root.audience_hgei {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Parent holder public key does not derive root audience_hgei"
                .to_string(),
        ));
    }
    if child.issuer_hgei != root.audience_hgei {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Child issuer_hgei does not match parent audience_hgei".to_string(),
        ));
    }

    // 3. Verify child Ed25519 signature under DomainContext::HcapCapabilityToken
    if !child.verify_signature(&parent_hpk) {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Invalid HCapTokenV3 Ed25519 signature".to_string(),
        ));
    }

    // 4. Enforce monotonic attenuation invariants (child can NEVER widen parent authority)
    if child.target_service_hgei != root.target_service_hgei
        || child.max_cost_budget > root.max_cost_budget
        || child.grant_expiry_utc_s > root.grant_expiry_utc_s
        || !child
            .allowed_ops
            .iter()
            .all(|op| root.allowed_ops.contains(op))
    {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Child token violates monotonic attenuation bounds".to_string(),
        ));
    }

    // 5. Enforce child HoK session binding, op scope, budget, expiry, and child CCBF revocation
    child
        .verify_invocation(
            verified_session_hgei,
            &state.service_hgei,
            op_id,
            requested_cost,
            now_s,
            &ccbf,
        )
        .map_err(|e| record_reject(child.audience_hgei.to_bech32m(), e.to_string()))?;

    Ok(child)
}
