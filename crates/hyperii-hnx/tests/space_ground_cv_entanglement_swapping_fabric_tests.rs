#![forbid(unsafe_code)]
//! # Stage 248 Integration Tests: Space-Ground CV Entanglement Swapping Teleportation Mesh Fabric (`HAES`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Frame Processing & Ingress Offload Validation
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: Wire Layout, Byte Packing & Alignment Invariants
//! - ADR-360: High-Capacity Free-Space Optical Transmission & Spatial Multiplexing
//! - ADR-397: Trans-Atmospheric Spiral Wavefront Correction & Adaptive Optics
//! - ADR-479: Space-Ground Continuous-Variable Entanglement Swapping Teleportation Routing Fabric (Stage 248)
//!
//! Conformance: CONF-230 (IETF draft-hyperii-core-protocol-03)

use hyperii_hnx::space_ground_cv_entanglement_swapping_fabric::*;

fn default_auth_key() -> [u8; 32] {
    [0x5Au8; 32]
}

fn sample_endpoints() -> ([u8; 32], [u8; 32]) {
    let mut tx = [0u8; 32];
    let mut rx = [0u8; 32];
    tx[0] = 0x66;
    tx[1] = 0x77;
    rx[0] = 0x88;
    rx[1] = 0x99;
    (tx, rx)
}

#[test]
fn test_stage248_haes_full_lifecycle_all_profiles() {
    let profiles = [
        PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY,
        PROFILE_INTER_SATELLITE_MULTI_HOP_TELEPORTATION_ROUTING,
        PROFILE_ATMOSPHERIC_TURBULENCE_ADAPTIVE_SWAPPING,
        PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_NETWORK_FABRIC,
    ];

    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    for (idx, &profile) in profiles.iter().enumerate() {
        let epoch = (idx as u32) + 1;
        let mut engine = HaesCvEntanglementSwappingEngine::new(epoch - 1).with_auth_key(auth_key);

        let node_count = 16;
        let nodes: Vec<_> = (0..node_count).map(make_test_haes_node).collect();
        let merkle_root = engine
            .initialize_swapping_relay_and_calibration(profile, &nodes, &tx, &rx)
            .expect("step1 calibrate must succeed");
        assert_ne!(merkle_root, [0u8; 32]);

        let telemetry: Vec<_> = (0..node_count)
            .map(|i| HaesSwappingTelemetryEntry {
                node_id: i,
                swapped_entanglement_fidelity_permille: 950 + (i % 30),
                bell_measurement_efficiency_permille: 940 + (i % 20) * 2,
                cv_excess_noise_permille: 15 + (i % 10),
            })
            .collect();

        let tel_digest = engine
            .resolve_swapping_telemetry_and_measurement(&telemetry)
            .expect("step2 telemetry must succeed");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine
            .latch_state(epoch, 200_000)
            .expect("step3 latch must succeed");

        assert_eq!(desc.magic, HAES_SWAPPING_FABRIC_MAGIC);
        assert_eq!(desc.version, HAES_SWAPPING_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAES_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.evaluated_swapping_nodes_count, node_count);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert_eq!(desc.swapping_relay_merkle_root, merkle_root);
        assert_eq!(desc.swapping_telemetry_digest, tel_digest);
        assert!(desc.execution_latency_ns <= MAX_HAES_LATENCY_NS);

        // Verification via wire roundtrip
        assert_eq!(wire.len(), HAES_SWAPPING_FABRIC_WIRE_LEN);
        let parsed = HaesDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("from_wire_bytes must succeed");
        assert_eq!(parsed, desc);

        HaesCvEntanglementSwappingEngine::verify_descriptor(&desc, &auth_key)
            .expect("verify_descriptor must succeed");
    }
}

#[test]
fn test_stage248_haes_comprehensive_16_point_tamper_matrix() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();
    let mut engine = HaesCvEntanglementSwappingEngine::new(0).with_auth_key(auth_key);

    let nodes: Vec<_> = (0..8).map(make_test_haes_node).collect();
    engine
        .initialize_swapping_relay_and_calibration(
            PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY,
            &nodes,
            &tx,
            &rx,
        )
        .unwrap();

    let telemetry: Vec<_> = (0..8)
        .map(|i| HaesSwappingTelemetryEntry {
            node_id: i,
            swapped_entanglement_fidelity_permille: 955,
            bell_measurement_efficiency_permille: 960,
            cv_excess_noise_permille: 20,
        })
        .collect();
    engine
        .resolve_swapping_telemetry_and_measurement(&telemetry)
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
        12,  // Evaluated nodes count
        16,  // Mean swapped fidelity
        28,  // Mean classical relay propagation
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
        let res = HaesDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be strictly rejected",
            offset
        );
    }
}

#[test]
fn test_stage248_haes_edge_cases_and_invariants() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    // Invariant 1: tx == rx collision
    let mut engine = HaesCvEntanglementSwappingEngine::new(0).with_auth_key(auth_key);
    let nodes: Vec<_> = (0..4).map(make_test_haes_node).collect();
    let err_col = engine.initialize_swapping_relay_and_calibration(
        PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY,
        &nodes,
        &tx,
        &tx,
    );
    assert!(matches!(
        err_col,
        Err(HaesCvEntanglementSwappingError::EndpointIdentityCollision)
    ));

    // Invariant 2: empty nodes calibration
    let mut engine2 = HaesCvEntanglementSwappingEngine::new(0).with_auth_key(auth_key);
    assert!(matches!(
        engine2.initialize_swapping_relay_and_calibration(
            PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY,
            &[],
            &tx,
            &rx,
        ),
        Err(HaesCvEntanglementSwappingError::EmptyCalibrationEntries)
    ));

    // Invariant 3: out of bounds telemetry
    let mut engine3 = HaesCvEntanglementSwappingEngine::new(0).with_auth_key(auth_key);
    engine3
        .initialize_swapping_relay_and_calibration(
            PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY,
            &nodes,
            &tx,
            &rx,
        )
        .unwrap();

    let invalid_tel = vec![
        HaesSwappingTelemetryEntry {
            node_id: 0,
            swapped_entanglement_fidelity_permille: 500, // Below min 800
            bell_measurement_efficiency_permille: 950,
            cv_excess_noise_permille: 20,
        },
        HaesSwappingTelemetryEntry {
            node_id: 1,
            swapped_entanglement_fidelity_permille: 950,
            bell_measurement_efficiency_permille: 950,
            cv_excess_noise_permille: 20,
        },
        HaesSwappingTelemetryEntry {
            node_id: 2,
            swapped_entanglement_fidelity_permille: 950,
            bell_measurement_efficiency_permille: 950,
            cv_excess_noise_permille: 20,
        },
        HaesSwappingTelemetryEntry {
            node_id: 3,
            swapped_entanglement_fidelity_permille: 950,
            bell_measurement_efficiency_permille: 950,
            cv_excess_noise_permille: 20,
        },
    ];
    assert!(matches!(
        engine3.resolve_swapping_telemetry_and_measurement(&invalid_tel),
        Err(HaesCvEntanglementSwappingError::SwappedFidelityOutOfBounds { .. })
    ));
}
