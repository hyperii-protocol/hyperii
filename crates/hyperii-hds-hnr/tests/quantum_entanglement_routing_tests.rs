#![forbid(unsafe_code)]
//! Integration and 16-Point Tamper Matrix Tests for Stage 126:
//! Quantum Entanglement Swapping & Bell-State Teleportation Repeaters Mesh Engine (`CONF-108`).

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::quantum_entanglement_routing::{
    BellSwapRepeaterReceipt, ElementaryEprLinkEntry, QuantumEntanglementDescriptor,
    QuantumEntanglementEngine, QuantumEntanglementError, FLAG_ALL_QUANTUM_ENTANGLEMENT_STAGES,
    MAX_BELL_FIDELITY_PERMILLE, MAX_CHSH_CORRELATION_MILLI, MAX_DECOHERENCE_WINDOW_US,
    MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS, MIN_BELL_FIDELITY_PERMILLE, MIN_CHSH_CORRELATION_MILLI,
    QUANTUM_ENTANGLEMENT_MAGIC, QUANTUM_ENTANGLEMENT_WIRE_LEN,
    REPEATER_GENERATION_1G_HERALDED_PURIFICATION, REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
    REPEATER_GENERATION_3G_ONE_WAY_CLUSTER_STATE, REPEATER_HYBRID_SATELLITE_FIBER_BELL_SWAP,
};

fn build_links(count: u16) -> Vec<ElementaryEprLinkEntry> {
    (0..count)
        .map(|i| ElementaryEprLinkEntry {
            segment_index: i,
            bell_fidelity_permille: 940 + (i % 4) * 10,
            chsh_violation_milli: 2_600 + (i % 4) * 20,
            heralding_coincidence_digest: [(i as u8).wrapping_add(0x31); 32],
        })
        .collect()
}

fn build_receipts(count: u16) -> Vec<BellSwapRepeaterReceipt> {
    (0..count)
        .map(|i| BellSwapRepeaterReceipt {
            hop_index: i,
            repeater_node_hgei: HgeiV3([(i as u8).wrapping_add(0x41); 32]),
            pauli_correction_frame: (i % 4) as u8,
            memory_dwell_us: 1_500 + (i as u32) * 200,
            bsm_syndrome_digest: [(i as u8).wrapping_add(0x61); 32],
        })
        .collect()
}

#[test]
fn integration_stage126_quantum_entanglement_lifecycle() {
    let alice = HgeiV3([0xC1u8; 32]);
    let bob = HgeiV3([0xC2u8; 32]);
    let mut engine = QuantumEntanglementEngine::new(alice, bob, [0x66u8; 32]).expect("engine init");

    let archs = [
        REPEATER_GENERATION_1G_HERALDED_PURIFICATION,
        REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
        REPEATER_GENERATION_3G_ONE_WAY_CLUSTER_STATE,
        REPEATER_HYBRID_SATELLITE_FIBER_BELL_SWAP,
    ];

    for (idx, &arch) in archs.iter().enumerate() {
        let epoch = (idx + 1) as u32;
        let links = build_links(8);
        let epr_root = engine
            .execute_step1_purify_elementary_epr_links(arch, &links)
            .expect("step 1");

        let receipts = build_receipts(4);
        let swap_digest = engine
            .execute_step2_execute_bell_state_swapping(&receipts)
            .expect("step 2");

        let desc = engine
            .execute_step3_latch_entanglement_route_state(
                epoch,
                arch,
                4,
                512,
                955,
                2_640,
                6_600,
                epr_root,
                swap_digest,
            )
            .expect("step 3");

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), QUANTUM_ENTANGLEMENT_WIRE_LEN);
        assert_eq!(&wire[0..4], &QUANTUM_ENTANGLEMENT_MAGIC);

        let decoded = QuantumEntanglementDescriptor::from_wire_bytes(&wire).expect("decode");
        assert_eq!(decoded.stage_flags, FLAG_ALL_QUANTUM_ENTANGLEMENT_STAGES);
        assert_eq!(decoded.repeater_architecture, arch);
        assert_eq!(decoded.entanglement_epoch, epoch);
        assert_eq!(decoded.repeater_hop_count, 4);
        assert_eq!(decoded.distilled_epr_pairs, 512);
        assert_eq!(decoded.bell_state_fidelity_permille, 955);
        assert_eq!(decoded.chsh_violation_milli, 2_640);
        assert_eq!(decoded.memory_coherence_elapsed_us, 6_600);
        assert_eq!(decoded.epr_purification_merkle_root, epr_root);
        assert_eq!(decoded.bell_swap_pauli_digest, swap_digest);
        assert!(decoded.execution_latency_ns <= MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS);
    }
}

#[test]
fn integration_stage126_quantum_entanglement_16_point_tamper_matrix() {
    let alice = HgeiV3([0xD1u8; 32]);
    let bob = HgeiV3([0xD2u8; 32]);
    let mut engine = QuantumEntanglementEngine::new(alice, bob, [0x77u8; 32]).expect("engine init");

    let links = build_links(4);
    let epr_root = engine
        .execute_step1_purify_elementary_epr_links(REPEATER_GENERATION_2G_QEC_CSS_ENCODED, &links)
        .expect("step 1");
    let receipts = build_receipts(4);
    let swap_digest = engine
        .execute_step2_execute_bell_state_swapping(&receipts)
        .expect("step 2");
    let desc = engine
        .execute_step3_latch_entanglement_route_state(
            1,
            REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
            4,
            512,
            955,
            2_640,
            6_600,
            epr_root,
            swap_digest,
        )
        .expect("step 3");

    let valid_wire = desc.to_wire_bytes();

    // 1. Magic corruption
    let mut w1 = valid_wire;
    w1[0] ^= 0xFF;
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w1),
        Err(QuantumEntanglementError::InvalidMagic(_))
    ));

    // 2. Version corruption
    let mut w2 = valid_wire;
    w2[4] = 99;
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w2),
        Err(QuantumEntanglementError::UnsupportedVersion(99))
    ));

    // 3. Stage flags incomplete
    let mut w3 = valid_wire;
    w3[5] = 0x07;
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w3),
        Err(QuantumEntanglementError::InvalidStageFlags(0x07))
    ));

    // 4. Unsupported repeater architecture
    let mut w4 = valid_wire;
    w4[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w4),
        Err(QuantumEntanglementError::UnsupportedRepeaterArchitecture(0))
    ));

    // 5. Zero entanglement epoch
    let mut w5 = valid_wire;
    w5[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w5),
        Err(QuantumEntanglementError::InvalidEpochProgression { .. })
    ));

    // 6. Zero repeater hop count
    let mut w6 = valid_wire;
    w6[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w6),
        Err(QuantumEntanglementError::ZeroRepeaterHopCount)
    ));

    // 7. Zero distilled EPR pairs
    let mut w7 = valid_wire;
    w7[16..20].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w7),
        Err(QuantumEntanglementError::ZeroDistilledEprPairs)
    ));

    // 8. Insufficient Bell-state fidelity
    let mut w8 = valid_wire;
    w8[20..22].copy_from_slice(&(MIN_BELL_FIDELITY_PERMILLE - 10).to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w8),
        Err(QuantumEntanglementError::InsufficientBellFidelity { .. })
    ));

    // 9. CHSH inequality violation failure
    let mut w9 = valid_wire;
    w9[22..24].copy_from_slice(&(MIN_CHSH_CORRELATION_MILLI - 100).to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w9),
        Err(QuantumEntanglementError::ChshInequalityViolationFailure { .. })
    ));

    // 10. Quantum memory decoherence exceeded
    let mut w10 = valid_wire;
    w10[24..28].copy_from_slice(&(MAX_DECOHERENCE_WINDOW_US + 1).to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w10),
        Err(QuantumEntanglementError::QuantumMemoryDecoherenceExceeded { .. })
    ));

    // 11. Latency SLO exceeded
    let mut w11 = valid_wire;
    w11[28..36].copy_from_slice(&(MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS + 1).to_be_bytes());
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w11),
        Err(QuantumEntanglementError::LatencySloExceeded { .. })
    ));

    // 12. Identical endpoints
    let mut w12 = valid_wire;
    w12[68..100].copy_from_slice(&alice.0);
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w12),
        Err(QuantumEntanglementError::IdenticalEndpoints)
    ));

    // 13. Zero epr_purification_merkle_root
    let mut w13 = valid_wire;
    w13[100..132].fill(0);
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w13),
        Err(QuantumEntanglementError::ZeroHashCommitment(_))
    ));

    // 14. Zero post_teleportation_state_root
    let mut w14 = valid_wire;
    w14[164..196].fill(0);
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w14),
        Err(QuantumEntanglementError::ZeroHashCommitment(_))
    ));

    // 15. Non-zero reserved bytes
    let mut w15 = valid_wire;
    w15[200] = 0x5A;
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w15),
        Err(QuantumEntanglementError::InvalidReservedBytes)
    ));

    // 16. MAC bit-flip forgery
    let mut w16 = valid_wire;
    w16[239] ^= 0x01;
    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&w16),
        Err(QuantumEntanglementError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage126_quantum_entanglement_latency_slo_and_regression_enforcement() {
    assert!(QuantumEntanglementEngine::new(
        HgeiV3([0x11u8; 32]),
        HgeiV3([0x11u8; 32]),
        [0x77u8; 32]
    )
    .is_err());

    let mut engine =
        QuantumEntanglementEngine::new(HgeiV3([0x11u8; 32]), HgeiV3([0x22u8; 32]), [0x77u8; 32])
            .expect("engine init");

    assert!(matches!(
        engine
            .execute_step1_purify_elementary_epr_links(REPEATER_GENERATION_2G_QEC_CSS_ENCODED, &[]),
        Err(QuantumEntanglementError::EmptyEprLinks)
    ));

    let links = build_links(4);
    let mut over_fidelity = links.clone();
    over_fidelity[0].bell_fidelity_permille = MAX_BELL_FIDELITY_PERMILLE + 1;
    assert!(matches!(
        engine.execute_step1_purify_elementary_epr_links(
            REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
            &over_fidelity
        ),
        Err(QuantumEntanglementError::InsufficientBellFidelity { .. })
    ));

    let mut super_tsirelson = links.clone();
    super_tsirelson[0].chsh_violation_milli = MAX_CHSH_CORRELATION_MILLI + 1;
    assert!(matches!(
        engine.execute_step1_purify_elementary_epr_links(
            REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
            &super_tsirelson
        ),
        Err(QuantumEntanglementError::ChshInequalityViolationFailure { .. })
    ));

    let epr_root = engine
        .execute_step1_purify_elementary_epr_links(REPEATER_GENERATION_2G_QEC_CSS_ENCODED, &links)
        .expect("step 1");

    let mut bad_pauli = build_receipts(2);
    bad_pauli[1].pauli_correction_frame = 4;
    assert!(matches!(
        engine.execute_step2_execute_bell_state_swapping(&bad_pauli),
        Err(QuantumEntanglementError::InvalidPauliCorrectionFrame(4))
    ));

    let receipts = build_receipts(4);
    let swap_digest = engine
        .execute_step2_execute_bell_state_swapping(&receipts)
        .expect("step 2");

    let d1 = engine
        .execute_step3_latch_entanglement_route_state(
            5,
            REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
            4,
            512,
            955,
            2_640,
            6_600,
            epr_root,
            swap_digest,
        )
        .expect("epoch 5");
    assert!(d1.execution_latency_ns <= MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_entanglement_route_state(
            4,
            REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
            4,
            512,
            955,
            2_640,
            6_600,
            epr_root,
            swap_digest,
        ),
        Err(QuantumEntanglementError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));

    assert!(matches!(
        QuantumEntanglementDescriptor::from_wire_bytes(&[0u8; 100]),
        Err(QuantumEntanglementError::InvalidWireLength { .. })
    ));
}
