#![forbid(unsafe_code)]
//! Integration tests for Stage 143: Neutral Atom Rydberg Array Coherent State Excitation & Optical Trap Lattice Engine.

use hyperii_crypto::{
    make_test_rydberg_node, OpticalTrapCalibrationEntry, RydbergArrayLatticeDescriptor,
    RydbergArrayLatticeEngine, RydbergArrayLatticeError, RydbergExcitationTelemetryEntry,
    FLAG_ALL_RYDBERG_STAGES, MAX_RYDBERG_LATENCY_NS, PROFILE_CESIUM_133_OPTICAL_LATTICE,
    PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER, PROFILE_STRONTIUM_88_ALKALINE_EARTH,
    PROFILE_YTTERBIUM_171_NUCLEAR_SPIN, RYDBERG_ARRAY_LATTICE_MAGIC,
    RYDBERG_ARRAY_LATTICE_WIRE_LEN,
};
use std::time::Instant;

fn sample_trap_calibration_entries(count: usize) -> Vec<OpticalTrapCalibrationEntry> {
    (0..count)
        .map(|i| OpticalTrapCalibrationEntry {
            site_index: i as u32,
            trap_depth_microkelvin: 1_500 + ((i as u32 % 40) * 10),
            trap_waist_nanometers: 900 + (i as u16 % 15),
            atom_occupancy_permille: 960 + (i as u16 % 30),
            atom_loss_rate_ppm: 80 + (i as u32 % 15),
            site_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_excitation_telemetry_entries(count: usize) -> Vec<RydbergExcitationTelemetryEntry> {
    (0..count)
        .map(|i| RydbergExcitationTelemetryEntry {
            pulse_index: i as u16,
            rabi_frequency_khz: 6_500 + ((i as u32 % 10) * 150),
            laser_detuning_khz: -400 + ((i as i32 % 25) * 40),
            blockade_radius_tenth_microns: 55 + (i as u16 % 8),
            spam_fidelity_bps: 9_940 + (i as u16 % 40),
            pulse_digest: [(((i + 1) * 47) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage143_rydberg_array_lifecycle() {
    let controller = make_test_rydberg_node(0x10);
    let observer = make_test_rydberg_node(0x20);

    let mut engine = RydbergArrayLatticeEngine::new(0);

    let trap_entries = sample_trap_calibration_entries(64);
    let excitation_entries = sample_excitation_telemetry_entries(8);

    let desc = engine
        .execute_full_rydberg_lifecycle(
            PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER,
            1,
            controller,
            observer,
            &trap_entries,
            2_500,
            &excitation_entries,
            75,
            6_500,
            55,
        )
        .expect("Full Rydberg array lifecycle should succeed");

    assert_eq!(desc.magic, RYDBERG_ARRAY_LATTICE_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_RYDBERG_STAGES);
    assert_eq!(desc.array_profile, PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER);
    assert_eq!(desc.array_epoch, 1);
    assert_eq!(desc.trap_site_count, 64);
    assert_eq!(desc.optical_trap_lifetime_ms, 2_500);
    assert_eq!(desc.principal_quantum_n, 75);
    assert_eq!(desc.rabi_frequency_khz, 6_500);
    assert_eq!(desc.blockade_radius_tenth_microns, 55);
    assert!(desc.execution_latency_ns <= MAX_RYDBERG_LATENCY_NS);

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), RYDBERG_ARRAY_LATTICE_WIRE_LEN);

    let parsed = RydbergArrayLatticeDescriptor::from_wire_bytes(&wire)
        .expect("Wire deserialization should succeed");
    assert_eq!(desc, parsed);
}

#[test]
fn integration_stage143_rydberg_array_tamper_matrix() {
    let controller = make_test_rydberg_node(0x30);
    let observer = make_test_rydberg_node(0x40);

    let mut engine = RydbergArrayLatticeEngine::new(0);

    let trap_entries = sample_trap_calibration_entries(32);
    let excitation_entries = sample_excitation_telemetry_entries(4);

    let desc = engine
        .execute_full_rydberg_lifecycle(
            PROFILE_CESIUM_133_OPTICAL_LATTICE,
            1,
            controller,
            observer,
            &trap_entries,
            3_000,
            &excitation_entries,
            85,
            8_000,
            65,
        )
        .expect("Full lifecycle should succeed");

    let canonical_wire = desc.to_wire_bytes();

    // Wire length check
    assert!(matches!(
        RydbergArrayLatticeDescriptor::from_wire_bytes(&canonical_wire[..239]),
        Err(RydbergArrayLatticeError::WireLengthMismatch { .. })
    ));

    // 16-point tamper rejection matrix
    let tamper_points = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        2,   // Magic byte 2
        3,   // Magic byte 3
        4,   // Version
        5,   // Flags
        6,   // Profile MSB
        7,   // Profile LSB
        8,   // Epoch byte
        12,  // Trap site count
        16,  // Rabi frequency
        20,  // Trap lifetime
        24,  // Principal quantum n
        36,  // Controller HGEI
        100, // Merkle root
        208, // Keyed MAC
    ];

    for &offset in &tamper_points {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0xFF;
        let result = RydbergArrayLatticeDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }
}

#[test]
fn integration_stage143_rydberg_array_latency_and_regression() {
    let controller = make_test_rydberg_node(0x50);
    let observer = make_test_rydberg_node(0x60);

    let mut engine = RydbergArrayLatticeEngine::new(0);

    let trap_entries = sample_trap_calibration_entries(128);
    let excitation_entries = sample_excitation_telemetry_entries(16);

    let profiles = [
        PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER,
        PROFILE_CESIUM_133_OPTICAL_LATTICE,
        PROFILE_STRONTIUM_88_ALKALINE_EARTH,
        PROFILE_YTTERBIUM_171_NUCLEAR_SPIN,
    ];

    let mut current_epoch = 0;
    for &profile in &profiles {
        let next_epoch = current_epoch + 1;
        let start = Instant::now();

        let desc = engine
            .execute_full_rydberg_lifecycle(
                profile,
                next_epoch,
                controller,
                observer,
                &trap_entries,
                1_200,
                &excitation_entries,
                65,
                4_500,
                50,
            )
            .expect("Lifecycle should succeed across all profiles");

        let duration = start.elapsed();
        assert!(
            duration.as_nanos() as u64 <= MAX_RYDBERG_LATENCY_NS,
            "Execution latency must remain within 10ms SLO budget"
        );
        assert_eq!(desc.array_profile, profile);
        assert_eq!(desc.array_epoch, next_epoch);

        current_epoch = next_epoch;
    }

    // Attempt epoch regression
    let err = engine.execute_full_rydberg_lifecycle(
        PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER,
        current_epoch, // equal epoch is rejected
        controller,
        observer,
        &trap_entries,
        1_200,
        &excitation_entries,
        65,
        4_500,
        50,
    );
    assert!(matches!(
        err,
        Err(RydbergArrayLatticeError::NonMonotonicRydbergEpoch { .. })
    ));
}
