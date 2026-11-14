#![forbid(unsafe_code)]
//! # Stage 183 Integration Tests: Optical Lattice Clock (OLC) & Sub-10^-18 Fractional Frequency Metrology Engine

use hyperii_crypto::optical_lattice_clock::{
    make_test_olc_node, OlcLatticeTrapCalibrationEntry, OlcSpectroscopyTelemetryEntry,
    OpticalLatticeClockDescriptor, OpticalLatticeClockEngine, OpticalLatticeClockError,
    FLAG_ALL_OLC_STAGES, MAX_OLC_LATENCY_NS, OPTICAL_LATTICE_CLOCK_MAGIC,
    OPTICAL_LATTICE_CLOCK_VERSION, OPTICAL_LATTICE_CLOCK_WIRE_LEN,
    PROFILE_CADMIUM_111_DEEP_UV_INSENSITIVE_OPTICAL_CLOCK,
    PROFILE_PORTABLE_TRANSPORTABLE_RELATIVISTIC_GEODESY_OLC,
    PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
    PROFILE_YTTERBIUM_171_DUAL_OPTICAL_CLOCK_METROLOGY,
};

fn generate_test_calibrations(count: usize) -> Vec<OlcLatticeTrapCalibrationEntry> {
    (0..count)
        .map(|i| OlcLatticeTrapCalibrationEntry {
            site_index: i as u32,
            trapped_atom_count: 5_000 + ((i % 25) as u32) * 500,
            lattice_depth_recoil_er: 50 + ((i % 15) as u32) * 5,
            magic_wavelength_detuning_khz: 10 + ((i % 20) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<OlcSpectroscopyTelemetryEntry> {
    (0..count)
        .map(|i| OlcSpectroscopyTelemetryEntry {
            site_index: i as u32,
            fractional_frequency_instability_e18: 2 + ((i % 10) as u32),
            rabi_excitation_fraction_permille: 900 + ((i % 20) as u32) * 4,
            clock_laser_linewidth_mhz: 50 + ((i % 15) as u32) * 10,
            bbr_stark_correction_permille: 850 + ((i % 12) as u32) * 10,
        })
        .collect()
}

#[test]
fn integration_stage183_optical_lattice_clock_lifecycle() {
    let profiles = [
        PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
        PROFILE_YTTERBIUM_171_DUAL_OPTICAL_CLOCK_METROLOGY,
        PROFILE_CADMIUM_111_DEEP_UV_INSENSITIVE_OPTICAL_CLOCK,
        PROFILE_PORTABLE_TRANSPORTABLE_RELATIVISTIC_GEODESY_OLC,
    ];

    let mut current_epoch = 100;
    let mut engine = OpticalLatticeClockEngine::new(current_epoch);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_olc_node((0x10 + step_idx) as u8);
        let node_b = make_test_olc_node((0x80 + step_idx) as u8);
        current_epoch += 10;

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_olc_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .unwrap_or_else(|e| panic!("Failed profile {profile} at step {step_idx}: {e:?}"));

        assert_eq!(wire.len(), OPTICAL_LATTICE_CLOCK_WIRE_LEN);
        assert_eq!(desc.magic, OPTICAL_LATTICE_CLOCK_MAGIC);
        assert_eq!(desc.version, OPTICAL_LATTICE_CLOCK_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OLC_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.evaluated_site_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_OLC_LATENCY_NS);

        let decoded = OpticalLatticeClockDescriptor::from_wire_bytes(&wire)
            .unwrap_or_else(|e| panic!("Deserialization error: {e:?}"));
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage183_optical_lattice_clock_16_point_tamper_matrix() {
    let node_a = make_test_olc_node(0x42);
    let node_b = make_test_olc_node(0x43);
    let mut engine = OpticalLatticeClockEngine::new(0);

    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);

    let (_desc, wire) = engine
        .execute_full_olc_lifecycle(
            PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
            &calibrations,
            &telemetry,
            1,
            &node_a,
            &node_b,
        )
        .expect("Full lifecycle execution failed");

    // Comprehensive 16-point offset matrix
    let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = OpticalLatticeClockDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must be rejected by from_wire_bytes"
        );
    }
}

#[test]
fn integration_stage183_optical_lattice_clock_edge_cases_and_conformance() {
    let node_a = make_test_olc_node(0xAA);
    let node_b = make_test_olc_node(0xBB);
    let mut engine = OpticalLatticeClockEngine::new(50);

    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);

    // 1. Strict lifecycle step order enforcement
    let mut bad_order_engine = OpticalLatticeClockEngine::new(50);
    let tele_res = bad_order_engine.step2_measure_clock_spectroscopy(&telemetry);
    assert!(matches!(
        tele_res,
        Err(OpticalLatticeClockError::InvalidLifecycleOrder { .. })
    ));

    let latch_res = bad_order_engine.step3_latch_olc_state(51, &node_a, &node_b);
    assert!(matches!(
        latch_res,
        Err(OpticalLatticeClockError::InvalidLifecycleOrder { .. })
    ));

    // 2. Monotonic epoch progression enforcement
    engine
        .step1_calibrate_lattice_traps(
            PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
            &calibrations,
        )
        .expect("Calibration failed");
    engine
        .step2_measure_clock_spectroscopy(&telemetry)
        .expect("Telemetry measurement failed");

    let regressive_epoch_res = engine.step3_latch_olc_state(50, &node_a, &node_b);
    assert!(matches!(
        regressive_epoch_res,
        Err(OpticalLatticeClockError::NonMonotonicEpoch { .. })
    ));

    // 3. Endpoint collision rejection
    let collision_res = engine.step3_latch_olc_state(51, &node_a, &node_a);
    assert!(matches!(
        collision_res,
        Err(OpticalLatticeClockError::EndpointIdentityCollision)
    ));
}
