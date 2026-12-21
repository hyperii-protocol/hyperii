//! HyperII v3.0 — Source-Verified Rust Service & Handler Pattern
//!
//! Cargo.toml:
//!   hyperii = { version = "3.1.0", features = ["server", "ai-safety"] }

#![forbid(unsafe_code)]

use hyperii::crypto::CascadingBloomFilter;
use hyperii::prelude::*;
use std::collections::BTreeMap;

pub struct ServiceState {
    pub server_hgei: HgeiV3,
    pub issuer_pk: [u8; 32],
    pub human_approver_pk: [u8; 32],
    pub flip_gatekeeper: FlipGatekeeper,
    pub cpcp_pools: ClassCreditPools,
    pub ccbf: CascadingBloomFilter,
    pub records: BTreeMap<u64, String>,
    pub next_id: u64,
}

impl ServiceState {
    pub fn new(service_namespace: &str, issuer_pk: [u8; 32], human_approver_pk: [u8; 32]) -> Self {
        Self {
            server_hgei: HgeiV3::from_inception_bytes(service_namespace.as_bytes()),
            issuer_pk,
            human_approver_pk,
            flip_gatekeeper: FlipGatekeeper::new(),
            cpcp_pools: ClassCreditPools::new_standard(),
            ccbf: CascadingBloomFilter::new(),
            records: BTreeMap::new(),
            next_id: 1,
        }
    }
}

pub struct WriteRequest<'a> {
    pub caller_hgei: HgeiV3,
    pub token: &'a HCapTokenV3,
    pub flip_key: u128,
    pub fencing_token: u64,
    pub op_id: u32,
    pub now_utc_s: u64,
    pub raw_untrusted_memo: &'a str,
    pub committed_msg_id: [u8; 16],
    pub human_hitl_sig: Option<&'a [u8; 64]>,
}

/// Executes a full 5-layer protected operation:
/// L4 Capability + CCBF -> L2 FLIP Fence -> L5 Tainted<T> (0x05) -> L5 HITL (0x04) -> Store.
pub fn handle_protected_ai_write(
    state: &mut ServiceState,
    req: &WriteRequest<'_>,
) -> Result<u64, CanonicalErrorCategory> {
    // 1. Layer 4: Verify Ed25519 signature, Holder-of-Key audience_hgei, scope, budget, & CCBF.
    req.token
        .verify_authenticated_invocation(
            &state.issuer_pk,
            &req.caller_hgei,
            &state.server_hgei,
            req.op_id,
            1,
            req.now_utc_s,
            &state.ccbf,
        )
        .map_err(|_| CanonicalErrorCategory::PermissionDenied)?;

    // 2. Layer 5 (0x05): Quarantine untrusted external/LLM text before touching any sink.
    let tainted = Tainted::new_untrusted(req.raw_untrusted_memo.to_string(), req.caller_hgei);
    let sanitized = tainted.sanitize_with(|text| {
        !text.is_empty()
            && text.len() <= 240
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | ':'))
    })?;
    let clean_memo = sanitized.into_trusted_sink()?;

    // 3. Layer 5 (0x04): Verify parameter-committed Ed25519 Human Enclave approval.
    verify_ai_human_hitl_gate(
        true,
        &state.human_approver_pk,
        &req.committed_msg_id,
        req.op_id,
        req.human_hitl_sig,
    )?;

    // 4. Layer 2: Enforce BLAKE3 content-locked FLIP idempotency before DB mutation.
    let params_digest = blake3_hash(clean_memo.as_bytes());
    match state
        .flip_gatekeeper
        .check_and_fence(req.flip_key, params_digest, req.fencing_token)
    {
        FlipDecision::ExecuteFirstTime { .. } => {
            let id = state.next_id;
            state.next_id += 1;
            state.records.insert(id, clean_memo);
            Ok(id)
        }
        FlipDecision::CoalesceInFlightLease { .. } | FlipDecision::ReplayCachedResult(_) => {
            Ok(state.next_id.saturating_sub(1))
        }
        FlipDecision::RejectParameterMismatch => Err(CanonicalErrorCategory::ConflictAlreadyExists),
        FlipDecision::RejectStaleZombieFence { .. } => {
            Err(CanonicalErrorCategory::PreconditionFailed)
        }
    }
}
