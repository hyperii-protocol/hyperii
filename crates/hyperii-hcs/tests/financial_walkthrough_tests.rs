#![forbid(unsafe_code)]
//! Integration Test Suite: Stage 75 High-Frequency Financial RTGS & Escrow Settlement (Walkthrough 3)
//!
//! Master Specification §13.2, Table 11.4, Feature F4/F18, `CONF-057`.

use hyperii_crypto::HgeiV3;
use hyperii_hcs::financial_walkthrough::*;

#[test]
fn integration_stage75_complete_financial_walkthrough_execution() {
    let mac_key = [0x55u8; 32];
    let mut engine = FinancialWalkthroughEngine::new();
    let epoch_ns = 1_710_000_000_000_000_000;

    let descriptor = engine
        .run_complete_walkthrough(&mac_key, epoch_ns)
        .expect("Walkthrough 3 execution should succeed");

    // 1. Verify Header & Flag Invariants
    assert_eq!(descriptor.version, 1);
    assert_eq!(descriptor.currency, [b'U', b'S', b'D', 0]);
    assert_eq!(descriptor.amount_minor_units, 50_000_000);
    assert_eq!(descriptor.fencing_token, 101);
    assert_eq!(descriptor.execution_timestamp_ns, epoch_ns);

    let expected_flags = FLAG_RTGS_SETTLED
        | FLAG_CPCP_P1_RESERVED
        | FLAG_HTLC_ESCROW_RESOLVED
        | FLAG_HITL_ENCLAVE_VERIFIED;
    assert_eq!(descriptor.stage_flags, expected_flags);

    // 2. Verify Cryptographic Integrity
    assert!(descriptor.verify_mac(&mac_key));

    // 3. Verify Canonical Wire Encoding
    let wire = descriptor.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &FINANCIAL_SETTLEMENT_MAGIC);

    // 4. Verify Canonical Wire Decoding
    let decoded =
        FinancialSettlementLifecycleDescriptor::decode(&wire).expect("wire decode must succeed");
    assert_eq!(decoded, descriptor);
    assert!(decoded.verify_mac(&mac_key));
}

#[test]
fn integration_stage75_rtgs_cpcp_starvation_immunity_and_flip_dedup() {
    let mut engine = FinancialWalkthroughEngine::new();
    let debitor = HgeiV3([0xAAu8; 32]);
    let creditor = HgeiV3([0xBBu8; 32]);
    let settlement_id = [0x77u8; 16];

    let instruction = SettlementInstruction {
        settlement_id,
        debitor_hgei: debitor,
        creditor_hgei: creditor,
        amount_minor_units: 100_000_000, // $1,000,000.00
        currency: [b'U', b'S', b'D', 0],
        flip_fencing_token: 200,
    };

    // First execution succeeds
    let receipt1 = engine
        .execute_rtgs_transfer(&instruction, 1_000)
        .expect("initial transfer executes");
    assert_eq!(receipt1.status_code, 200);

    // Identical duplicate retry is coalesced and returns identical receipt digest
    let receipt2 = engine
        .execute_rtgs_transfer(&instruction, 1_005)
        .expect("duplicate retry returns cached result");
    assert_eq!(receipt1.receipt_digest, receipt2.receipt_digest);

    // Outdated/stale fencing token is rejected (ADR-310)
    let stale_instruction = SettlementInstruction {
        flip_fencing_token: 150, // Lower than active authority fence (200)
        ..instruction
    };
    let stale_err = engine.execute_rtgs_transfer(&stale_instruction, 1_010);
    assert!(matches!(stale_err, Err(FinancialError::FencingRejected(_))));
}

#[test]
fn integration_stage75_descriptor_wire_codec_and_16_point_tamper_matrix() {
    let mac_key = [0x77u8; 32];
    let mut engine = FinancialWalkthroughEngine::new();
    let desc = engine
        .run_complete_walkthrough(&mac_key, 2_000_000_000)
        .expect("walkthrough should succeed");

    let wire = desc.encode();
    assert_eq!(wire.len(), 240);

    // 16 distinct tamper offsets across the 240-byte descriptor
    let tamper_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        3,   // Magic byte 3
        4,   // Version
        5,   // Stage Flags
        6,   // Currency byte 0
        10,  // Fencing token high byte
        17,  // Fencing token low byte
        18,  // Amount byte 0
        26,  // Timestamp byte 0
        34,  // Debitor HGEI byte 0
        66,  // Creditor HGEI byte 0
        98,  // Settlement UUID byte 0
        114, // Escrow state root byte 0
        146, // Enclave signature hash byte 0
        208, // MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;

        let res = FinancialSettlementLifecycleDescriptor::decode(&tampered);
        if let Ok(tampered_desc) = res {
            assert!(
                !tampered_desc.verify_mac(&mac_key),
                "Tampered descriptor at offset {offset} must fail MAC verification"
            );
        }
    }
}
