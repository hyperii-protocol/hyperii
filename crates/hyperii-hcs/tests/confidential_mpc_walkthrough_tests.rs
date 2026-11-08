#![forbid(unsafe_code)]
//! # Stage 78 Integration Tests: Confidential Enclave MPC & Zero-Knowledge Tool Attestation (Walkthrough 6)
//!
//! Master Specification §11.3, §10.4, Table 11.4; ADR-323, ADR-325, ADR-327, ADR-330; Feature F12/F14; CONF-060.

use hyperii_crypto::enclave::EnclaveEnvironment;
use hyperii_crypto::HgeiV3;
use hyperii_hcs::confidential_mpc_walkthrough::{
    ConfidentialEnclaveMpcDescriptor, ConfidentialMpcWalkthroughEngine, ENCLAVE_MPC_MAGIC,
    FLAG_CONFIDENTIAL_RECEIPT_VALID, FLAG_ENCLAVE_QUOTE_VERIFIED, FLAG_LATTICE_ZK_PROVEN,
    FLAG_MPC_THRESHOLD_RECONSTRUCTED, WIRE_LEN,
};

#[test]
fn integration_stage78_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x78u8; 32];
    let worker_hgei = HgeiV3([0x33u8; 32]);
    let requester_hgei = HgeiV3([0x44u8; 32]);

    let flags = FLAG_ENCLAVE_QUOTE_VERIFIED
        | FLAG_MPC_THRESHOLD_RECONSTRUCTED
        | FLAG_LATTICE_ZK_PROVEN
        | FLAG_CONFIDENTIAL_RECEIPT_VALID;

    let desc = ConfidentialEnclaveMpcDescriptor {
        version: 1,
        stage_flags: flags,
        mpc_threshold: 3,
        mpc_total_shares: 5,
        enclave_env_id: 1, // TPM 2.0
        reserved_hdr: [0u8; 4],
        execution_timestamp_ns: 1_710_000_123_000_000_000,
        cost_budget_minor_units: 10_000,
        enclave_worker_hgei: worker_hgei,
        requester_hgei,
        pcr_measurement_digest: [0x55u8; 32],
        aggregated_mpc_signature: [0x66u8; 32],
        lattice_zk_commitment: [0x77u8; 32],
        tool_invocation_id: [0x88u8; 16],
        mac: [0u8; 32],
    };

    let mut desc = desc;
    desc.mac = desc.compute_descriptor_mac(&auth_key);

    // 1. Verify byte-exact wire length and magic
    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &ENCLAVE_MPC_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(wire[5], 0x0F);

    // 2. Decode and verify MAC
    let decoded = ConfidentialEnclaveMpcDescriptor::decode(&wire).expect("decode");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // 3. 16-point tamper rejection sweep
    let tamper_indices = [0, 3, 4, 5, 6, 8, 10, 16, 24, 32, 64, 96, 128, 160, 192, 208];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0xAA;
        if idx <= 4 {
            assert!(ConfidentialEnclaveMpcDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = ConfidentialEnclaveMpcDescriptor::decode(&tampered).expect("decode ok");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage78_hardware_enclave_quote_and_mpc_signing() {
    let worker_hgei = HgeiV3([0x66u8; 32]);
    let engine = ConfidentialMpcWalkthroughEngine::new_standard(worker_hgei);
    let nonce = [0x55u8; 32];
    let timestamp_s = 1_710_000_500;

    // Step 1: Validate hardware enclave quote
    let quote = engine
        .execute_step1_enclave_attestation(&nonce, timestamp_s)
        .expect("step 1 enclave attestation");
    assert_eq!(quote.enclave_env, EnclaveEnvironment::Tpm2);
    assert_eq!(quote.platform_id, [0x55u8; 16]);

    // Step 2: Swarm MPC 3-of-5 threshold signing
    let authorized_nodes = vec![
        HgeiV3([0x10u8; 32]),
        HgeiV3([0x20u8; 32]),
        HgeiV3([0x30u8; 32]),
        HgeiV3([0x40u8; 32]),
        HgeiV3([0x50u8; 32]),
    ];
    let action = [0xCCu8; 32];
    let seed = [0xDDu8; 32];

    let sig = engine
        .execute_step2_mpc_threshold_signing(&action, &seed, &authorized_nodes)
        .expect("step 2 mpc signing");
    assert_ne!(sig, [0u8; 32]);
}

#[test]
fn integration_stage78_full_walkthrough_and_lattice_zk_verification() {
    let auth_key = [0x88u8; 32];
    let worker_hgei = HgeiV3([0x11u8; 32]);
    let requester_hgei = HgeiV3([0x22u8; 32]);
    let engine = ConfidentialMpcWalkthroughEngine::new_standard(worker_hgei);

    let tool_context = b"CONFIDENTIAL_AGENT_PORTFOLIO_ARBITRAGE_EXECUTION";
    let tool_id = [0xEEu8; 16];

    let desc = engine
        .run_complete_walkthrough(
            requester_hgei,
            tool_context,
            tool_id,
            15_000,
            &auth_key,
            1_710_000_123_000_000_000,
        )
        .expect("complete walkthrough");

    assert_eq!(desc.stage_flags, 0x0F);
    assert!(desc.verify_mac(&auth_key));
    assert_eq!(desc.cost_budget_minor_units, 15_000);
    assert_eq!(desc.mpc_threshold, 3);
    assert_eq!(desc.mpc_total_shares, 5);
    assert_eq!(desc.enclave_worker_hgei, worker_hgei);
    assert_eq!(desc.requester_hgei, requester_hgei);
    assert_ne!(desc.lattice_zk_commitment, [0u8; 32]);
}
