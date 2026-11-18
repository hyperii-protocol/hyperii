#![forbid(unsafe_code)]
//! # Stage 245 Integration Tests: Cryogenic Nanowire Hyper-Entangled Graph State & Multi-Party Secret Sharing Engine (`SNHG`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-476: Superconducting Nanowire Time-Frequency Hyper-Entangled Graph State Multi-Party Secret Sharing Engine (Stage 245)
//!
//! Conformance: CONF-227 (IETF draft-hyperii-core-protocol-03)

use hyperii_crypto::nanowire_hyper_entangled_graph::*;

fn default_auth_key() -> [u8; 32] {
    [0x5Au8; 32]
}

fn sample_endpoints() -> ([u8; 32], [u8; 32]) {
    let mut tx = [0u8; 32];
    let mut rx = [0u8; 32];
    tx[0] = 0x11;
    tx[1] = 0x22;
    rx[0] = 0x33;
    rx[1] = 0x44;
    (tx, rx)
}

#[test]
fn test_stage245_snhg_full_lifecycle_all_profiles() {
    let profiles = [
        PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH,
        PROFILE_MULTI_PARTY_QUANTUM_SECRET_SHARING_THRESHOLD_SCHEME,
        PROFILE_CRYOGENIC_NANOWIRE_TIME_BIN_FREQUENCY_COMB_MESH,
        PROFILE_FAULT_TOLERANT_HIGH_DIMENSIONAL_GRAPH_PARITY_ENGINE,
    ];

    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    for (idx, &profile) in profiles.iter().enumerate() {
        let epoch = (idx as u32) + 1;
        let mut engine = SnhgHyperGraphEngine::new(epoch - 1).with_auth_key(auth_key);

        let node_count = 16;
        let nodes: Vec<_> = (0..node_count).map(make_test_snhg_node).collect();
        let merkle_root = engine
            .initialize_hyper_graph_and_calibration(profile, &nodes, &tx, &rx)
            .expect("step1 calibrate must succeed");
        assert_ne!(merkle_root, [0u8; 32]);

        let telemetry: Vec<_> = (0..node_count)
            .map(|i| SnhgTransductionTelemetryEntry {
                node_id: i,
                entanglement_visibility_permille: 960 + (i % 30),
                time_frequency_purity_permille: 970 + (i % 25),
                qber_permille: 15 + (i % 20),
            })
            .collect();

        let tel_digest = engine
            .resolve_transduction_telemetry_and_secret_sharing(&telemetry)
            .expect("step2 telemetry must succeed");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine
            .latch_state(epoch, 250_000)
            .expect("step3 latch must succeed");

        assert_eq!(desc.magic, SNHG_HYPER_GRAPH_MAGIC);
        assert_eq!(desc.version, SNHG_HYPER_GRAPH_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNHG_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.evaluated_hyper_nodes_count, node_count);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert_eq!(desc.hyper_graph_merkle_root, merkle_root);
        assert_eq!(desc.transduction_telemetry_digest, tel_digest);
        assert!(desc.execution_latency_ns <= MAX_SNHG_LATENCY_NS);

        // Verification via wire roundtrip
        assert_eq!(wire.len(), SNHG_HYPER_GRAPH_WIRE_LEN);
        let parsed = SnhgDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("from_wire_bytes must succeed");
        assert_eq!(parsed, desc);

        SnhgHyperGraphEngine::verify_descriptor(&desc, &auth_key)
            .expect("verify_descriptor must succeed");
    }
}

#[test]
fn test_stage245_snhg_comprehensive_16_point_tamper_matrix() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();
    let mut engine = SnhgHyperGraphEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (0..8).map(make_test_snhg_node).collect();
    engine
        .initialize_hyper_graph_and_calibration(
            PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH,
            &nodes,
            &tx,
            &rx,
        )
        .unwrap();

    let telemetry: Vec<_> = (0..8)
        .map(|i| SnhgTransductionTelemetryEntry {
            node_id: i,
            entanglement_visibility_permille: 955,
            time_frequency_purity_permille: 965,
            qber_permille: 20,
        })
        .collect();
    engine
        .resolve_transduction_telemetry_and_secret_sharing(&telemetry)
        .unwrap();

    let (desc, _) = engine.latch_state(1, 200_000).unwrap();
    let clean_wire = desc.to_wire_bytes();

    // 16 strategic tamper injection offsets across the 240-byte wire layout
    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version byte
        5,   // Flags byte
        6,   // Profile ID low byte
        8,   // Epoch byte 0
        12,  // Evaluated nodes count
        16,  // Mean entanglement visibility
        28,  // Mean coincidence resolving time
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
        let res = SnhgDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be strictly rejected",
            offset
        );
    }
}

#[test]
fn test_stage245_snhg_edge_cases_and_invariants() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    // Invariant 1: tx == rx collision
    let mut engine = SnhgHyperGraphEngine::new(0).with_auth_key(auth_key);
    let nodes: Vec<_> = (0..4).map(make_test_snhg_node).collect();
    let err_col = engine.initialize_hyper_graph_and_calibration(
        PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH,
        &nodes,
        &tx,
        &tx,
    );
    assert!(matches!(
        err_col,
        Err(SnhgHyperGraphError::EndpointIdentityCollision)
    ));

    // Invariant 2: empty nodes calibration
    let mut engine2 = SnhgHyperGraphEngine::new(0).with_auth_key(auth_key);
    assert!(matches!(
        engine2.initialize_hyper_graph_and_calibration(
            PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH,
            &[],
            &tx,
            &rx,
        ),
        Err(SnhgHyperGraphError::EmptyCalibrationEntries)
    ));

    // Invariant 3: out of bounds telemetry
    let mut engine3 = SnhgHyperGraphEngine::new(0).with_auth_key(auth_key);
    engine3
        .initialize_hyper_graph_and_calibration(
            PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH,
            &nodes,
            &tx,
            &rx,
        )
        .unwrap();

    let invalid_tel = vec![
        SnhgTransductionTelemetryEntry {
            node_id: 0,
            entanglement_visibility_permille: 500, // Below min 850
            time_frequency_purity_permille: 950,
            qber_permille: 20,
        },
        SnhgTransductionTelemetryEntry {
            node_id: 1,
            entanglement_visibility_permille: 950,
            time_frequency_purity_permille: 950,
            qber_permille: 20,
        },
        SnhgTransductionTelemetryEntry {
            node_id: 2,
            entanglement_visibility_permille: 950,
            time_frequency_purity_permille: 950,
            qber_permille: 20,
        },
        SnhgTransductionTelemetryEntry {
            node_id: 3,
            entanglement_visibility_permille: 950,
            time_frequency_purity_permille: 950,
            qber_permille: 20,
        },
    ];
    assert!(matches!(
        engine3.resolve_transduction_telemetry_and_secret_sharing(&invalid_tel),
        Err(SnhgHyperGraphError::EntanglementVisibilityOutOfBounds { .. })
    ));
}
