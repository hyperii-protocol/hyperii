#![forbid(unsafe_code)]
//! # Stage 224 Integration Tests: Deep-Space Coherent Free-Space Optical Quantum Entanglement Ingress & Trans-Planetary Adaptive Polarization Demultiplexing Engine

use hyperii_hnx::free_space_quantum_ingress::{
    make_test_fqip_node, FqipApertureCalibrationEntry, FqipDescriptor,
    FqipEntanglementTelemetryEntry, FqipQuantumIngressEngine, FqipQuantumIngressError,
    FLAG_ALL_FQIP_STAGES, FQIP_QUANTUM_INGRESS_MAGIC, FQIP_QUANTUM_INGRESS_VERSION,
    FQIP_QUANTUM_INGRESS_WIRE_LEN, MAX_FQIP_LATENCY_NS,
    PROFILE_CROSS_PLANETARY_ENTANGLED_PHOTON_RELAY, PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
    PROFILE_GEO_TO_GROUND_POLARIZATION_DEMULTIPLEXING,
    PROFILE_TURBULENT_ATMOSPHERE_SPATIAL_DIVERSITY,
};

fn generate_test_apertures(count: usize) -> Vec<FqipApertureCalibrationEntry> {
    (0..count)
        .map(|i| FqipApertureCalibrationEntry {
            aperture_id: i as u32,
            subaperture_count: 64 + ((i % 8) as u32) * 8,
            actuator_stroke_nm: 1_500 + ((i % 10) as u32) * 50,
            correction_bandwidth_hz: 2_000 + ((i % 12) as u32) * 100,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<FqipEntanglementTelemetryEntry> {
    (0..count)
        .map(|i| FqipEntanglementTelemetryEntry {
            channel_id: i as u32,
            strehl_ratio_permille: 920 + ((i % 10) as u32) * 5,
            polarization_extinction_db_scaled: 30_000 + ((i % 15) as u32) * 500,
            coincidence_fidelity_permille: 980 + ((i % 12) as u32),
        })
        .collect()
}

#[test]
fn integration_stage224_fqip_quantum_ingress_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
        PROFILE_GEO_TO_GROUND_POLARIZATION_DEMULTIPLEXING,
        PROFILE_CROSS_PLANETARY_ENTANGLED_PHOTON_RELAY,
        PROFILE_TURBULENT_ATMOSPHERE_SPATIAL_DIVERSITY,
    ];

    let mut current_epoch = 100;
    let mut engine = FqipQuantumIngressEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_fqip_node((0x10 + step_idx) as u8);
        let node_b = make_test_fqip_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let apertures = generate_test_apertures(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_fqip_lifecycle(
                profile,
                &apertures,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("FQIP full lifecycle execution must succeed");

        assert_eq!(wire.len(), FQIP_QUANTUM_INGRESS_WIRE_LEN);
        assert_eq!(&wire[0..4], &FQIP_QUANTUM_INGRESS_MAGIC);
        assert_eq!(wire[4], FQIP_QUANTUM_INGRESS_VERSION);
        assert_eq!(wire[5], FLAG_ALL_FQIP_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_optical_channels_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_FQIP_LATENCY_NS);

        let decoded = FqipDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage224_fqip_quantum_ingress_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = FqipQuantumIngressEngine::new(10).with_auth_key(auth_key);
    let apertures = generate_test_apertures(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_fqip_node(0x31);
    let node_b = make_test_fqip_node(0x32);

    let (_desc, wire) = engine
        .execute_full_fqip_lifecycle(
            PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
            &apertures,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Baseline execution must succeed");

    let tamper_offsets: [usize; 16] = [
        0,   // Magic byte 0
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile ID byte 0
        8,   // Epoch byte 0
        12,  // Evaluated optical channels count
        16,  // Mean adaptive optics Strehl ratio
        20,  // Mean polarization extinction ratio
        24,  // Mean entanglement fidelity
        28,  // Mean atmospheric scintillation index
        32,  // Mean quantum bit error rate
        48,  // Tx Master HGEI start
        80,  // Rx Target HGEI start
        112, // Aperture calibration Merkle root start
        144, // Entanglement telemetry digest start
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = FqipDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {offset} must be strictly rejected"
        );
    }
}

#[test]
fn integration_stage224_fqip_quantum_ingress_edge_cases() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_fqip_node(0x11);
    let node_b = make_test_fqip_node(0x22);

    let mut engine = FqipQuantumIngressEngine::new(50).with_auth_key(auth_key);
    let apertures = generate_test_apertures(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision
    let collision_res = engine.execute_full_fqip_lifecycle(
        PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
        &apertures,
        &telemetry,
        51,
        &node_a,
        &node_a,
    );
    assert_eq!(
        collision_res.err(),
        Some(FqipQuantumIngressError::EndpointIdentityCollision)
    );

    // Non-monotonic epoch
    let non_mono_res = engine.execute_full_fqip_lifecycle(
        PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
        &apertures,
        &telemetry,
        49,
        &node_a,
        &node_b,
    );
    assert_eq!(
        non_mono_res.err(),
        Some(FqipQuantumIngressError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 49,
        })
    );
}
