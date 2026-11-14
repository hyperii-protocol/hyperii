#![forbid(unsafe_code)]
//! # Stage 186 Integration Tests: Optically Levitated Nanoparticle & Ultrasensitive Optomechanical Force/Torque Sensor Mesh Engine

use hyperii_hnx::optically_levitated_nanoparticle::{
    make_test_lev_node, LevitatedNanoparticleDescriptor, LevitatedNanoparticleEngine,
    LevitatedNanoparticleError, LevitatedTelemetryEntry, LevitatedTrapCalibrationEntry,
    FLAG_ALL_LEV_STAGES, LEVITATED_NANOPARTICLE_MAGIC, LEVITATED_NANOPARTICLE_VERSION,
    LEVITATED_NANOPARTICLE_WIRE_LEN, MAX_LEVITATED_LATENCY_NS,
    PROFILE_HIGH_FREQUENCY_ELECTRIC_QUADRUPOLE_LEVITATION_MESH,
    PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_LEVITATED_TRAP,
    PROFILE_NANODIAMOND_SPIN_MECHANICAL_TORQUE_GYROSCOPE,
    PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR,
};

fn generate_test_calibrations(count: usize) -> Vec<LevitatedTrapCalibrationEntry> {
    (0..count)
        .map(|i| LevitatedTrapCalibrationEntry {
            particle_index: i as u32,
            trapping_frequency_khz: 180 + ((i % 20) as u32) * 15,
            phonon_occupancy_milli_quanta: 120 + ((i % 15) as u32) * 25,
            vacuum_pressure_nano_mbar: 40 + ((i % 10) as u32) * 6,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<LevitatedTelemetryEntry> {
    (0..count)
        .map(|i| LevitatedTelemetryEntry {
            particle_index: i as u32,
            force_sensitivity_zeptonewtons: 60 + ((i % 18) as u32) * 5,
            torque_sensitivity_yocto_nm: 40 + ((i % 12) as u32) * 5,
            rotation_frequency_mhz: 600 + ((i % 10) as u32) * 40,
        })
        .collect()
}

#[test]
fn integration_stage186_optically_levitated_nanoparticle_lifecycle() {
    let profiles = [
        PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR,
        PROFILE_NANODIAMOND_SPIN_MECHANICAL_TORQUE_GYROSCOPE,
        PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_LEVITATED_TRAP,
        PROFILE_HIGH_FREQUENCY_ELECTRIC_QUADRUPOLE_LEVITATION_MESH,
    ];

    let mut current_epoch = 200;
    let mut engine = LevitatedNanoparticleEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_lev_node((0x10 + step_idx) as u8);
        let node_b = make_test_lev_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_lev_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), LEVITATED_NANOPARTICLE_WIRE_LEN);
        assert_eq!(desc.magic, LEVITATED_NANOPARTICLE_MAGIC);
        assert_eq!(desc.version, LEVITATED_NANOPARTICLE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_LEV_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_particle_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_LEVITATED_LATENCY_NS);

        let decoded = LevitatedNanoparticleDescriptor::from_wire_bytes(&wire)
            .expect("Decoded wire must match");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage186_optically_levitated_nanoparticle_16_point_tamper_matrix() {
    let node_a = make_test_lev_node(0x35);
    let node_b = make_test_lev_node(0x75);

    let mut engine = LevitatedNanoparticleEngine::new(100);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_lev_lifecycle(
            PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR,
            &calibrations,
            &telemetry,
            110,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution failed");

    // 16 tamper points across distinct semantic regions
    let tamper_offsets = [
        0, 1, 3,   // Magic
        4,   // Version
        5,   // Flags
        6,   // Profile ID
        8,   // Epoch
        12,  // Particle count
        16,  // Trapping frequency
        20,  // Phonon occupancy
        24,  // Force sensitivity
        28,  // Torque sensitivity
        40,  // Latency
        48,  // Node A
        80,  // Node B
        208, // Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = LevitatedNanoparticleDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at byte {offset} should have failed verification"
        );
    }
}

#[test]
fn integration_stage186_optically_levitated_nanoparticle_edge_cases_and_conformance() {
    let node_a = make_test_lev_node(0x45);
    let node_b = make_test_lev_node(0x85);

    let mut engine = LevitatedNanoparticleEngine::new(20);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // Non-monotonic epoch check
    let res = engine.execute_full_lev_lifecycle(
        PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR,
        &calibrations,
        &telemetry,
        20, // Not > 20
        &node_a,
        &node_b,
    );
    assert!(matches!(
        res,
        Err(LevitatedNanoparticleError::NonMonotonicEpoch { .. })
    ));

    // Collision check
    let res_coll = engine.execute_full_qgm_lifecycle_like(
        PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR,
        &calibrations,
        &telemetry,
        30,
        &node_a,
        &node_a,
    );
    assert_eq!(
        res_coll.unwrap_err(),
        LevitatedNanoparticleError::EndpointIdentityCollision
    );
}

trait HelperExt {
    fn execute_full_qgm_lifecycle_like(
        &mut self,
        profile_id: u16,
        calibrations: &[LevitatedTrapCalibrationEntry],
        telemetry: &[LevitatedTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            LevitatedNanoparticleDescriptor,
            [u8; LEVITATED_NANOPARTICLE_WIRE_LEN],
        ),
        LevitatedNanoparticleError,
    >;
}

impl HelperExt for LevitatedNanoparticleEngine {
    fn execute_full_qgm_lifecycle_like(
        &mut self,
        profile_id: u16,
        calibrations: &[LevitatedTrapCalibrationEntry],
        telemetry: &[LevitatedTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            LevitatedNanoparticleDescriptor,
            [u8; LEVITATED_NANOPARTICLE_WIRE_LEN],
        ),
        LevitatedNanoparticleError,
    > {
        self.execute_full_lev_lifecycle(
            profile_id,
            calibrations,
            telemetry,
            target_epoch,
            tx_master,
            rx_target,
        )
    }
}
