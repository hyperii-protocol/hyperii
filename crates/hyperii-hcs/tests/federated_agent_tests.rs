#![forbid(unsafe_code)]
//! Integration tests for Stage 74: End-to-End Cross-Organization Federated AI Agent Workflow (Walkthrough 2).
//!
//! Master Specification §13.4.2 (Appendix D), §9.3, §11.1, Table 11.4, Feature F3, Feature F4, Feature F12,
//! `ADR-310`, `ADR-318`, `ADR-319`, `ADR-320`, `ADR-322`.

use hyperii_crypto::HgeiV3;
use hyperii_hcs::federated_agent::{
    FederatedAgentError, FederatedAgentWorkflowDescriptor, FederatedAgentWorkflowEngine,
    FederatedFlipGatekeeper, FEDERATED_AGENT_MAGIC, FLAG_BADP_PIPELINE_VALID, FLAG_FLIP_COMMITTED,
    FLAG_HCAP_DELEGATED, FLAG_TRACE_FORKED, WIRE_LEN,
};

#[test]
fn integration_stage74_complete_federated_workflow_execution() {
    let orch = HgeiV3([0x31; 32]);
    let delegate = HgeiV3([0x32; 32]);
    let trace_key = [0x41; 32];
    let auth_key = [0x42; 32];

    let engine = FederatedAgentWorkflowEngine::new(orch, delegate, trace_key, auth_key);
    let parent_trace = [0x55; 16];
    let desc = engine
        .run_complete_workflow(&parent_trace, 42, 2_000_000)
        .expect("Walkthrough 2 must execute completely");

    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_HCAP_DELEGATED | FLAG_BADP_PIPELINE_VALID | FLAG_TRACE_FORKED | FLAG_FLIP_COMMITTED
    );
    assert_eq!(desc.pipeline_slot_count, 3);
    assert_eq!(desc.fencing_token, 42);
    assert_eq!(desc.remaining_budget_us, 2_000_000);
    assert_eq!(desc.orchestrator_hgei, orch);
    assert_eq!(desc.delegate_agent_hgei, delegate);
    assert_ne!(desc.blinded_trace_id, [0u8; 32]);
    assert_ne!(desc.idempotency_key, [0u8; 32]);
    assert_ne!(desc.pipeline_merkle_root, [0u8; 32]);

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &FEDERATED_AGENT_MAGIC);

    let decoded = FederatedAgentWorkflowDescriptor::from_bytes(&wire, &auth_key)
        .expect("Wire decoding must succeed");
    assert_eq!(decoded, desc);
}

#[test]
fn integration_stage74_badp_pipeline_and_flip_retry_coalescing() {
    let orch = HgeiV3([0x51; 32]);
    let delegate = HgeiV3([0x52; 32]);
    let trace_key = [0x61; 32];
    let auth_key = [0x62; 32];
    let engine = FederatedAgentWorkflowEngine::new(orch, delegate, trace_key, auth_key);

    let (validator, root) = engine
        .execute_step2_badp_pipeline()
        .expect("step 2 pipeline");
    assert_eq!(validator.slots.len(), 3);
    assert_eq!(validator.slots[0].op_name, "InventoryCheck");
    assert_eq!(validator.slots[1].op_name, "ReserveStock");
    assert_eq!(validator.slots[2].op_name, "PlaceOrder");
    assert_ne!(root, [0u8; 32]);

    // Test FlipGatekeeper duplicate retry rejection
    let mut gatekeeper = FederatedFlipGatekeeper::new();
    let id_key = [0x99; 32];

    // First commit with fencing token 100 succeeds
    let commit1 = gatekeeper
        .commit_mutating_action(id_key, 100)
        .expect("first commit");
    assert!(commit1);

    // Duplicate retry with same idempotency key is coalesced
    let retry_err = gatekeeper.commit_mutating_action(id_key, 100);
    assert!(matches!(
        retry_err,
        Err(FederatedAgentError::DuplicateRetryCoalesced { idempotency_key: k }) if k == id_key
    ));

    // Stale/regressed fencing token (< 100) must be rejected
    let stale_key = [0x88; 32];
    let stale_err = gatekeeper.commit_mutating_action(stale_key, 99);
    assert!(matches!(
        stale_err,
        Err(FederatedAgentError::FencingTokenRegression {
            expected_min: 100,
            received: 99
        })
    ));
}

#[test]
fn integration_stage74_descriptor_wire_codec_and_16_point_tamper_matrix() {
    let orch = HgeiV3([0x71; 32]);
    let delegate = HgeiV3([0x72; 32]);
    let auth_key = [0x83; 32];
    let blinded_trace = [0x91; 32];
    let id_key = [0x92; 32];
    let pipe_root = [0x93; 32];

    let desc = FederatedAgentWorkflowDescriptor::new_signed(
        FLAG_HCAP_DELEGATED | FLAG_BADP_PIPELINE_VALID,
        3,
        50,
        1_500_000,
        1_700_000_123_456,
        orch,
        delegate,
        blinded_trace,
        id_key,
        pipe_root,
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &FEDERATED_AGENT_MAGIC);

    // 16-point tamper rejection matrix
    for offset in [
        0, 4, 5, 6, 8, 12, 16, 24, 56, 88, 120, 152, 184, 191, 192, 223,
    ] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            FederatedAgentWorkflowDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tamper at byte offset {offset} must fail MAC verification"
        );
    }
}
