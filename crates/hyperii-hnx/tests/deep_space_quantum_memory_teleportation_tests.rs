#![forbid(unsafe_code)]
//! # Stage 246 Integration Tests: Deep-Space Quantum Memory Teleportation Fabric (`HAQT`)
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
//! - ADR-477: Deep-Space Orbital Quantum Memory Continuous-Variable Teleportation Fabric (Stage 246)
//!
//! Conformance: CONF-228 (IETF draft-hyperii-core-protocol-03)

use hyperii_hnx::deep_space_quantum_memory_teleportation::*;

fn default_auth_key() -> [u8; 32] {
    [0x5Au8; 32]
}

fn sample_endpoints() -> ([u8; 32], [u8; 32]) {
    let mut tx = [0u8; 32];
    let mut rx = [0u8; 32];
    tx[0] = 0x55;
    tx[1] = 0x66;
    rx[0] = 0x77;
    rx[1] = 0x88;
    (tx, rx)
}

#[test]
fn test_stage246_haqt_full_lifecycle_all_profiles() {
    let profiles = [
        PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY,
        PROFILE_CONTINUOUS_TIME_UNCONDITIONAL_CV_TELEPORTATION_TRUNK,
        PROFILE_DYNAMIC_SPACE_GROUND_QUANTUM_ASSISTED_ROUTING_FABRIC,
        PROFILE_INTER_CONSTELLATION_ENTANGLEMENT_SWAPPING_TELEPORTATION_MESH,
    ];

    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    for (idx, &profile) in profiles.iter().enumerate() {
        let epoch = (idx as u32) + 1;
        let mut engine = HaqtCvTeleportationEngine::new(epoch - 1).with_auth_key(auth_key);

        let channel_count = 16;
        let channels: Vec<_> = (0..channel_count).map(make_test_haqt_channel).collect();
        let merkle_root = engine
            .initialize_memory_relay_and_calibration(profile, &channels, &tx, &rx)
            .expect("step1 calibrate must succeed");
        assert_ne!(merkle_root, [0u8; 32]);

        let telemetry: Vec<_> = (0..channel_count)
            .map(|i| HaqtTeleportationTelemetryEntry {
                channel_id: i,
                teleportation_fidelity_permille: 950 + (i % 40),
                quantum_memory_coherence_time_ms: 1200 + (i % 50) * 10,
                cv_squeezing_db_scaled_100: 1000 + (i % 20) * 20,
            })
            .collect();

        let tel_digest = engine
            .resolve_teleportation_telemetry_and_routing(&telemetry)
            .expect("step2 telemetry must succeed");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine
            .latch_state(epoch, 200_000)
            .expect("step3 latch must succeed");

        assert_eq!(desc.magic, HAQT_QUANTUM_TELEPORTATION_MAGIC);
        assert_eq!(desc.version, HAQT_QUANTUM_TELEPORTATION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAQT_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.evaluated_memory_channels_count, channel_count);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert_eq!(desc.memory_relay_merkle_root, merkle_root);
        assert_eq!(desc.teleportation_telemetry_digest, tel_digest);
        assert!(desc.execution_latency_ns <= MAX_HAQT_LATENCY_NS);

        // Verification via wire roundtrip
        assert_eq!(wire.len(), HAQT_QUANTUM_TELEPORTATION_WIRE_LEN);
        let parsed = HaqtDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("from_wire_bytes must succeed");
        assert_eq!(parsed, desc);

        HaqtCvTeleportationEngine::verify_descriptor(&desc, &auth_key)
            .expect("verify_descriptor must succeed");
    }
}

#[test]
fn test_stage246_haqt_comprehensive_16_point_tamper_matrix() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();
    let mut engine = HaqtCvTeleportationEngine::new(0).with_auth_key(auth_key);

    let channels: Vec<_> = (0..8).map(make_test_haqt_channel).collect();
    engine
        .initialize_memory_relay_and_calibration(
            PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY,
            &channels,
            &tx,
            &rx,
        )
        .unwrap();

    let telemetry: Vec<_> = (0..8)
        .map(|i| HaqtTeleportationTelemetryEntry {
            channel_id: i,
            teleportation_fidelity_permille: 955,
            quantum_memory_coherence_time_ms: 1500,
            cv_squeezing_db_scaled_100: 1200,
        })
        .collect();
    engine
        .resolve_teleportation_telemetry_and_routing(&telemetry)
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
        12,  // Evaluated channels count
        16,  // Mean teleportation fidelity
        28,  // Mean classical feedforward latency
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
        let res = HaqtDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {} MUST be strictly rejected",
            offset
        );
    }
}

#[test]
fn test_stage246_haqt_edge_cases_and_invariants() {
    let (tx, rx) = sample_endpoints();
    let auth_key = default_auth_key();

    // Invariant 1: tx == rx collision
    let mut engine = HaqtCvTeleportationEngine::new(0).with_auth_key(auth_key);
    let channels: Vec<_> = (0..4).map(make_test_haqt_channel).collect();
    let err_col = engine.initialize_memory_relay_and_calibration(
        PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY,
        &channels,
        &tx,
        &tx,
    );
    assert!(matches!(
        err_col,
        Err(HaqtCvTeleportationError::EndpointIdentityCollision)
    ));

    // Invariant 2: empty channels calibration
    let mut engine2 = HaqtCvTeleportationEngine::new(0).with_auth_key(auth_key);
    assert!(matches!(
        engine2.initialize_memory_relay_and_calibration(
            PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY,
            &[],
            &tx,
            &rx,
        ),
        Err(HaqtCvTeleportationError::EmptyCalibrationEntries)
    ));

    // Invariant 3: out of bounds telemetry
    let mut engine3 = HaqtCvTeleportationEngine::new(0).with_auth_key(auth_key);
    engine3
        .initialize_memory_relay_and_calibration(
            PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY,
            &channels,
            &tx,
            &rx,
        )
        .unwrap();

    let invalid_tel = vec![
        HaqtTeleportationTelemetryEntry {
            channel_id: 0,
            teleportation_fidelity_permille: 500, // Below min 800
            quantum_memory_coherence_time_ms: 1000,
            cv_squeezing_db_scaled_100: 1000,
        },
        HaqtTeleportationTelemetryEntry {
            channel_id: 1,
            teleportation_fidelity_permille: 950,
            quantum_memory_coherence_time_ms: 1000,
            cv_squeezing_db_scaled_100: 1000,
        },
        HaqtTeleportationTelemetryEntry {
            channel_id: 2,
            teleportation_fidelity_permille: 950,
            quantum_memory_coherence_time_ms: 1000,
            cv_squeezing_db_scaled_100: 1000,
        },
        HaqtTeleportationTelemetryEntry {
            channel_id: 3,
            teleportation_fidelity_permille: 950,
            quantum_memory_coherence_time_ms: 1000,
            cv_squeezing_db_scaled_100: 1000,
        },
    ];
    assert!(matches!(
        engine3.resolve_teleportation_telemetry_and_routing(&invalid_tel),
        Err(HaqtCvTeleportationError::TeleportationFidelityOutOfBounds { .. })
    ));
}
