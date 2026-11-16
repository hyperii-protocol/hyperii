#![forbid(unsafe_code)]
//! # Stage 214 Integration Tests: Deep-Space Coherent Quantum Entanglement Swarm Interlink Engine

use hyperii_hnx::quantum_entanglement_interlink::{
    make_test_dqei_node, DqeiEntanglementInterlinkDescriptor, DqeiEntanglementInterlinkEngine,
    DqeiEntanglementInterlinkError, DqeiEntanglementTelemetryEntry, DqeiSourceCalibrationEntry,
    DQEI_ENTANGLEMENT_INTERLINK_MAGIC, DQEI_ENTANGLEMENT_INTERLINK_VERSION,
    DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN, FLAG_ALL_DQEI_STAGES, MAX_DQEI_LATENCY_NS,
    PROFILE_BELL_STATE_PARITY_TELEMETRY_MESH,
    PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION,
    PROFILE_QUANTUM_REPEATER_ENTANGLEMENT_ROUTING,
    PROFILE_RELATIVISTIC_CLOCK_ENTANGLED_SYNCHRONIZATION,
};

fn generate_test_calibrations(count: usize) -> Vec<DqeiSourceCalibrationEntry> {
    (0..count)
        .map(|i| DqeiSourceCalibrationEntry {
            link_id: i as u32,
            pump_wavelength_pm: 775_000 + ((i % 10) as u32) * 50,
            generation_rate_khz: 50_000 + ((i % 15) as u32) * 1_000,
            spectral_brightness_cps_mw_nm: 100_000 + ((i % 20) as u32) * 2_000,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<DqeiEntanglementTelemetryEntry> {
    (0..count)
        .map(|i| DqeiEntanglementTelemetryEntry {
            link_id: i as u32,
            bell_state_fidelity_permille: 975 + ((i % 15) as u32),
            chsh_s_value_scaled: 2_720 + ((i % 20) as u32) * 5,
            coincidence_ps: 150 + ((i % 10) as u32) * 2,
        })
        .collect()
}

#[test]
fn integration_stage214_dqei_entanglement_interlink_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION,
        PROFILE_BELL_STATE_PARITY_TELEMETRY_MESH,
        PROFILE_QUANTUM_REPEATER_ENTANGLEMENT_ROUTING,
        PROFILE_RELATIVISTIC_CLOCK_ENTANGLED_SYNCHRONIZATION,
    ];

    let mut current_epoch = 100;
    let mut engine = DqeiEntanglementInterlinkEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_dqei_node((0x10 + step_idx) as u8);
        let node_b = make_test_dqei_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_dqei_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("DQEI full lifecycle execution must succeed");

        assert_eq!(wire.len(), DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN);
        assert_eq!(&wire[0..4], &DQEI_ENTANGLEMENT_INTERLINK_MAGIC);
        assert_eq!(wire[4], DQEI_ENTANGLEMENT_INTERLINK_VERSION);
        assert_eq!(wire[5], FLAG_ALL_DQEI_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_entanglement_link_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_DQEI_LATENCY_NS);

        let decoded = DqeiEntanglementInterlinkDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage214_dqei_entanglement_interlink_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = DqeiEntanglementInterlinkEngine::new(10).with_auth_key(auth_key);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_dqei_node(0x31);
    let node_b = make_test_dqei_node(0x32);

    let (_desc, wire) = engine
        .execute_full_dqei_lifecycle(
            PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION,
            &calibrations,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = DqeiEntanglementInterlinkDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = DqeiEntanglementInterlinkDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage214_dqei_entanglement_interlink_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = DqeiEntanglementInterlinkEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_dqei_node(0x44);
    let node_b = make_test_dqei_node(0x55);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_dqei_lifecycle(
            PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION,
            &calibrations,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        DqeiEntanglementInterlinkError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = DqeiEntanglementInterlinkEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_dqei_lifecycle(
            PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION,
            &calibrations,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        DqeiEntanglementInterlinkError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
