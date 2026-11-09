#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::constitutional_governance::{
    ConstitutionalGovernanceDescriptor, ConstitutionalGovernanceEngine,
    CONSTITUTIONAL_GOVERNANCE_WIRE_LEN, MAX_GOVERNANCE_LATENCY_NS, SUPERMAJORITY_QUORUM_BPS,
};

#[test]
fn integration_stage100_constitutional_governance_multi_epoch_upgrade() {
    let auth_key = [0xA1u8; 32];
    let governor = HgeiV3([0xCCu8; 32]);
    let engine = ConstitutionalGovernanceEngine::new(governor, auth_key);

    let vals = vec![
        (HgeiV3([0x10u8; 32]), 36_000),
        (HgeiV3([0x20u8; 32]), 64_000),
    ];

    // Epoch 1: Core Runtime Upgrade
    let (prop1, quad1) = engine
        .execute_step1_submit_constitutional_proposal(
            1,
            b"centennial_runtime_upgrade_v3_1",
            [0x88u8; 32],
            &vals,
        )
        .expect("Epoch 1 Step 1 ok");
    let root1 = engine
        .execute_step2_verify_quadratic_tally(1, prop1, quad1, 8000, SUPERMAJORITY_QUORUM_BPS)
        .expect("Epoch 1 Step 2 ok");
    let desc1 = engine
        .execute_step3_activate_protocol_upgrade_and_latch(
            1,
            [0xE1u8; 16],
            vals.len() as u16,
            8000,
            1_700_000_000_000_000_000,
            prop1,
            quad1,
            root1,
            b"wasm_kernel_bytecode_centennial_v1",
        )
        .expect("Epoch 1 Step 3 ok");

    assert_eq!(desc1.constitutional_epoch, 1);
    assert_eq!(desc1.approval_stake_bps, 8000);
    assert_eq!(engine.current_epoch(), 1);
    assert_eq!(engine.active_constitution_root(), root1);
    assert!(engine.verify_governance_descriptor(&desc1).is_ok());
    assert_eq!(desc1.to_bytes().len(), CONSTITUTIONAL_GOVERNANCE_WIRE_LEN);

    // Epoch 2: Dynamic Fee Amendment
    let (prop2, quad2) = engine
        .execute_step1_submit_constitutional_proposal(
            2,
            b"dynamic_fee_policy_amendment_v3_2",
            [0x77u8; 32],
            &vals,
        )
        .expect("Epoch 2 Step 1 ok");
    let root2 = engine
        .execute_step2_verify_quadratic_tally(2, prop2, quad2, 9200, SUPERMAJORITY_QUORUM_BPS)
        .expect("Epoch 2 Step 2 ok");
    let desc2 = engine
        .execute_step3_activate_protocol_upgrade_and_latch(
            2,
            [0xE2u8; 16],
            vals.len() as u16,
            9200,
            1_700_000_200_000_000_000,
            prop2,
            quad2,
            root2,
            b"wasm_kernel_bytecode_centennial_v2",
        )
        .expect("Epoch 2 Step 3 ok");

    assert_eq!(desc2.constitutional_epoch, 2);
    assert_eq!(engine.current_epoch(), 2);
    assert_eq!(engine.active_constitution_root(), root2);
    assert_ne!(
        desc1.executed_bytecode_state_hash,
        desc2.executed_bytecode_state_hash
    );
    assert!(engine.verify_governance_descriptor(&desc2).is_ok());
}

#[test]
fn integration_stage100_constitutional_governance_tampered_mac_and_bit_flip() {
    let auth_key = [0xB2u8; 32];
    let governor = HgeiV3([0xDDu8; 32]);
    let engine = ConstitutionalGovernanceEngine::new(governor, auth_key);

    let vals = vec![(HgeiV3([0x05u8; 32]), 49_000)];
    let (prop, quad) = engine
        .execute_step1_submit_constitutional_proposal(
            1,
            b"tamper_test_proposal",
            [0x66u8; 32],
            &vals,
        )
        .expect("Step 1 ok");
    let root = engine
        .execute_step2_verify_quadratic_tally(1, prop, quad, 8800, SUPERMAJORITY_QUORUM_BPS)
        .expect("Step 2 ok");
    let desc = engine
        .execute_step3_activate_protocol_upgrade_and_latch(
            1,
            [0xFAu8; 16],
            vals.len() as u16,
            8800,
            1_700_000_000_000_000_000,
            prop,
            quad,
            root,
            b"tamper_test_bytecode",
        )
        .expect("Step 3 ok");

    let wire = desc.to_bytes();

    // 16-point single bit flip tamper verification
    for i in 0..16 {
        let bit_index = (i * 13 * 8) % (208 * 8);
        let byte_pos = bit_index / 8;
        let bit_pos = bit_index % 8;

        let mut tampered = wire;
        tampered[byte_pos] ^= 1 << bit_pos;

        let res = ConstitutionalGovernanceDescriptor::from_bytes(&tampered);
        if let Ok(tampered_desc) = res {
            assert!(
                tampered_desc.verify_mac(&auth_key).is_err(),
                "bit flip at byte {} bit {} must fail MAC",
                byte_pos,
                bit_pos
            );
        }
    }
}

#[test]
fn integration_stage100_constitutional_governance_latency_slo_and_regression_enforcement() {
    let auth_key = [0xC3u8; 32];
    let governor = HgeiV3([0xEEu8; 32]);
    let engine = ConstitutionalGovernanceEngine::new(governor, auth_key);

    let vals = vec![(HgeiV3([0x08u8; 32]), 81_000)];
    let (prop, quad) = engine
        .execute_step1_submit_constitutional_proposal(
            1,
            b"latency_slo_proposal",
            [0x55u8; 32],
            &vals,
        )
        .expect("Step 1 ok");
    let root = engine
        .execute_step2_verify_quadratic_tally(1, prop, quad, 8900, SUPERMAJORITY_QUORUM_BPS)
        .expect("Step 2 ok");
    let desc = engine
        .execute_step3_activate_protocol_upgrade_and_latch(
            1,
            [0xFBu8; 16],
            vals.len() as u16,
            8900,
            1_700_000_000_000_000_000,
            prop,
            quad,
            root,
            b"latency_slo_bytecode",
        )
        .expect("Step 3 ok");

    assert!(
        desc.execution_latency_ns <= MAX_GOVERNANCE_LATENCY_NS,
        "latency {} ns exceeded budget {} ns",
        desc.execution_latency_ns,
        MAX_GOVERNANCE_LATENCY_NS
    );
}
