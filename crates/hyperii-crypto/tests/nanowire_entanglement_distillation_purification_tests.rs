#![forbid(unsafe_code)]
//! # Stage 247 Integration Tests: Cryogenic Nanowire Topological Entanglement Distillation & Error Syndrome Purification Engine (`SNTP`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-478: Superconducting Nanowire Multiplexed Topological Entanglement Distillation & Quantum Error Syndrome Purification Engine (Stage 247)
//!
//! Conformance: CONF-229 (IETF draft-hyperii-core-protocol-03)

use hyperii_crypto::nanowire_entanglement_distillation_purification::*;

fn default_auth_key() -> [u8; 32] {
    [0x5Au8; 32]
}

fn sample_endpoints() -> ([u8; 32], [u8; 32]) {
    let mut tx = [0u8; 32];
    let mut rx = [0u8; 32];
    tx[0] = 0x12;
    tx[1] = 0x34;
    rx[0] = 0x56;
    rx[1] = 0x78;
    (tx, rx)
}

#[test]
fn test_stage247_sntp_full_lifecycle_all_profiles() {
    let profiles = [
        PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION,
        PROFILE_BBPSSW_ENTANGLEMENT_DISTILLATION_PROTOCOL,
        PROFILE_CRYOGENIC_NANOWIRE_PARITY_CHECK_MATRIX_ENGINE,
        PROFILE_FAULT_TOLERANT_STEANE_ERROR_CORRECTION_TRANSDUCTION,
    ];

    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    for (idx, &profile) in profiles.iter().enumerate() {
        let epoch = (idx as u32) + 1;
        let mut engine = SntpPurificationEngine::new(epoch - 1).with_auth_key(auth_key);

        let pair_count = 16;
        let pairs: Vec<_> = (0..pair_count).map(make_test_sntp_pair).collect();
        let merkle_root = engine
            .initialize_distillation_graph_and_calibration(profile, &pairs, &tx, &rx)
            .expect("step1 calibrate must succeed");
        assert_ne!(merkle_root, [0u8; 32]);

        let telemetry: Vec<_> = (0..pair_count)
            .map(|i| SntpPurificationTelemetryEntry {
                pair_id: i,
                purified_bell_fidelity_permille: 950 + (i % 30),
                distillation_success_probability_permille: 550 + (i % 20) * 10,
                residual_logical_error_rate_permille: 10 + (i % 15),
            })
            .collect();

        let tel_digest = engine
            .resolve_purification_telemetry_and_syndrome(&telemetry)
            .expect("step2 telemetry must succeed");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine
            .latch_state(epoch, 200_000)
            .expect("step3 latch must succeed");

        assert_eq!(desc.magic, SNTP_PURIFICATION_MAGIC);
        assert_eq!(desc.version, SNTP_PURIFICATION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNTP_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.evaluated_distillation_pairs_count, pair_count);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert_eq!(desc.distillation_graph_merkle_root, merkle_root);
        assert_eq!(desc.purification_telemetry_digest, tel_digest);
        assert!(desc.execution_latency_ns <= MAX_SNTP_LATENCY_NS);

        // Verification via wire roundtrip
        assert_eq!(wire.len(), SNTP_PURIFICATION_WIRE_LEN);
        let parsed = SntpDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("from_wire_bytes must succeed");
        assert_eq!(parsed, desc);

        SntpPurificationEngine::verify_descriptor(&desc, &auth_key)
            .expect("verify_descriptor must succeed");
    }
}

#[test]
fn test_stage247_sntp_comprehensive_16_point_tamper_matrix() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();
    let mut engine = SntpPurificationEngine::new(0).with_auth_key(auth_key);

    let pairs: Vec<_> = (0..8).map(make_test_sntp_pair).collect();
    engine
        .initialize_distillation_graph_and_calibration(
            PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION,
            &pairs,
            &tx,
            &rx,
        )
        .unwrap();

    let telemetry: Vec<_> = (0..8)
        .map(|i| SntpPurificationTelemetryEntry {
            pair_id: i,
            purified_bell_fidelity_permille: 960,
            distillation_success_probability_permille: 600,
            residual_logical_error_rate_permille: 15,
        })
        .collect();
    engine
        .resolve_purification_telemetry_and_syndrome(&telemetry)
        .unwrap();

    let (desc, _) = engine.latch_state(1, 180_000).unwrap();
    let clean_wire = desc.to_wire_bytes();

    // 16 strategic tamper injection offsets across the 240-byte wire layout
    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile ID low byte
        8,   // Epoch byte 0
        12,  // Evaluated pairs count
        16,  // Mean purified bell fidelity
        28,  // Mean yield rate
        40,  // Execution latency ns byte 0
        48,  // Tx master HGEI byte 0
        80,  // Rx target HGEI byte 0
        112, // Merkle root byte 0
        144, // Telemetry digest byte 0
        176, // Post-state root byte 0
        208, // Keyed BLAKE3 MAC byte 0
    ];

    for &offset in &tamper_offsets {
        let mut tampered = clean_wire;
        tampered[offset] ^= 0xA5;
        let res = SntpDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be strictly rejected",
            offset
        );
    }
}

#[test]
fn test_stage247_sntp_edge_cases_and_invariants() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    // Invariant 1: tx == rx collision
    let mut engine = SntpPurificationEngine::new(0).with_auth_key(auth_key);
    let pairs: Vec<_> = (0..4).map(make_test_sntp_pair).collect();
    let err_col = engine.initialize_distillation_graph_and_calibration(
        PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION,
        &pairs,
        &tx,
        &tx,
    );
    assert!(matches!(
        err_col,
        Err(SntpPurificationError::EndpointIdentityCollision)
    ));

    // Invariant 2: empty pairs calibration
    let mut engine2 = SntpPurificationEngine::new(0).with_auth_key(auth_key);
    assert!(matches!(
        engine2.initialize_distillation_graph_and_calibration(
            PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION,
            &[],
            &tx,
            &rx,
        ),
        Err(SntpPurificationError::EmptyCalibrationEntries)
    ));

    // Invariant 3: out of bounds telemetry
    let mut engine3 = SntpPurificationEngine::new(0).with_auth_key(auth_key);
    engine3
        .initialize_distillation_graph_and_calibration(
            PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION,
            &pairs,
            &tx,
            &rx,
        )
        .unwrap();

    let invalid_tel = vec![
        SntpPurificationTelemetryEntry {
            pair_id: 0,
            purified_bell_fidelity_permille: 500, // Below min 850
            distillation_success_probability_permille: 500,
            residual_logical_error_rate_permille: 20,
        },
        SntpPurificationTelemetryEntry {
            pair_id: 1,
            purified_bell_fidelity_permille: 950,
            distillation_success_probability_permille: 500,
            residual_logical_error_rate_permille: 20,
        },
        SntpPurificationTelemetryEntry {
            pair_id: 2,
            purified_bell_fidelity_permille: 950,
            distillation_success_probability_permille: 500,
            residual_logical_error_rate_permille: 20,
        },
        SntpPurificationTelemetryEntry {
            pair_id: 3,
            purified_bell_fidelity_permille: 950,
            distillation_success_probability_permille: 500,
            residual_logical_error_rate_permille: 20,
        },
    ];
    assert!(matches!(
        engine3.resolve_purification_telemetry_and_syndrome(&invalid_tel),
        Err(SntpPurificationError::BellFidelityOutOfBounds { .. })
    ));
}
