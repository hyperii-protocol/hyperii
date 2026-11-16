#![forbid(unsafe_code)]
//! # Stage 222 Integration Tests: Distributed Inter-Satellite Relativistic Quantum Time Transfer & Clock Synchronization Mesh Engine

use hyperii_hnx::satellite_relativistic_quantum_time::{
    make_test_srqt_node, SrqtDescriptor, SrqtEphemerisCalibrationEntry, SrqtRelativisticTimeEngine,
    SrqtRelativisticTimeError, SrqtTimeTransferTelemetryEntry, FLAG_ALL_SRQT_STAGES,
    MAX_SRQT_LATENCY_NS, PROFILE_DEEP_SPACE_QUANTUM_TIME_TRANSFER,
    PROFILE_GEO_GRAVITATIONAL_REDSHIFT_CALIBRATION, PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
    PROFILE_LUNAR_EARTH_OPTICAL_COMB_SYNC, SRQT_RELATIVISTIC_TIME_MAGIC,
    SRQT_RELATIVISTIC_TIME_VERSION, SRQT_RELATIVISTIC_TIME_WIRE_LEN,
};

fn generate_test_ephemeris(count: usize) -> Vec<SrqtEphemerisCalibrationEntry> {
    (0..count)
        .map(|i| SrqtEphemerisCalibrationEntry {
            satellite_id: i as u32,
            semi_major_axis_km: 7_000 + ((i % 10) as u32) * 50,
            orbital_velocity_mps: 7_500 + ((i % 12) as u32) * 20,
            gravitational_potential_micro_c2: 100 + ((i % 8) as u32) * 5,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SrqtTimeTransferTelemetryEntry> {
    (0..count)
        .map(|i| SrqtTimeTransferTelemetryEntry {
            link_id: i as u32,
            comb_stability_e18: 25 + ((i % 10) as u32),
            transfer_jitter_fs: 80 + ((i % 15) as u32) * 5,
            link_coherence_permille: 985 + ((i % 12) as u32),
        })
        .collect()
}

#[test]
fn integration_stage222_srqt_relativistic_time_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
        PROFILE_GEO_GRAVITATIONAL_REDSHIFT_CALIBRATION,
        PROFILE_DEEP_SPACE_QUANTUM_TIME_TRANSFER,
        PROFILE_LUNAR_EARTH_OPTICAL_COMB_SYNC,
    ];

    let mut current_epoch = 100;
    let mut engine = SrqtRelativisticTimeEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_srqt_node((0x10 + step_idx) as u8);
        let node_b = make_test_srqt_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let ephemeris = generate_test_ephemeris(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_srqt_lifecycle(
                profile,
                &ephemeris,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("SRQT full lifecycle execution must succeed");

        assert_eq!(wire.len(), SRQT_RELATIVISTIC_TIME_WIRE_LEN);
        assert_eq!(&wire[0..4], &SRQT_RELATIVISTIC_TIME_MAGIC);
        assert_eq!(wire[4], SRQT_RELATIVISTIC_TIME_VERSION);
        assert_eq!(wire[5], FLAG_ALL_SRQT_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_satellite_clocks_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_SRQT_LATENCY_NS);

        let decoded = SrqtDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage222_srqt_relativistic_time_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = SrqtRelativisticTimeEngine::new(10).with_auth_key(auth_key);
    let ephemeris = generate_test_ephemeris(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_srqt_node(0x31);
    let node_b = make_test_srqt_node(0x32);

    let (_desc, wire) = engine
        .execute_full_srqt_lifecycle(
            PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
            &ephemeris,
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
        12,  // Evaluated satellite clocks count
        16,  // Mean gravitational redshift correction
        20,  // Mean Sagnac effect compensation
        24,  // Mean optical frequency comb stability
        28,  // Mean two-way quantum time transfer jitter
        32,  // Mean inter-satellite link coherence
        48,  // Tx Master HGEI start
        80,  // Rx Target HGEI start
        112, // Ephemeris Merkle root start
        144, // Telemetry digest start
    ];

    for &offset in &tamper_offsets {
        let mut tampered_wire = wire;
        tampered_wire[offset] ^= 0x5A;
        let res = SrqtDescriptor::from_wire_bytes(&tampered_wire, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at wire offset {offset} must be strictly rejected"
        );
    }
}

#[test]
fn integration_stage222_srqt_relativistic_time_edge_cases() {
    let auth_key = [0x5Au8; 32];
    let node_a = make_test_srqt_node(0x11);
    let node_b = make_test_srqt_node(0x22);

    let mut engine = SrqtRelativisticTimeEngine::new(50).with_auth_key(auth_key);
    let ephemeris = generate_test_ephemeris(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision
    let collision_res = engine.execute_full_srqt_lifecycle(
        PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
        &ephemeris,
        &telemetry,
        51,
        &node_a,
        &node_a,
    );
    assert_eq!(
        collision_res.err(),
        Some(SrqtRelativisticTimeError::EndpointIdentityCollision)
    );

    // Non-monotonic epoch
    let non_mono_res = engine.execute_full_srqt_lifecycle(
        PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
        &ephemeris,
        &telemetry,
        49,
        &node_a,
        &node_b,
    );
    assert_eq!(
        non_mono_res.err(),
        Some(SrqtRelativisticTimeError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 49,
        })
    );
}
