#![forbid(unsafe_code)]
//! Integration tests for Stage 146: Ultra-High Vacuum Molecular Ion Optical Clock Lattice & Relativistic Redshift Geodesy Engine.

use hyperii_hnx::{
    make_test_clock_node, IonTrapPotentialCalibrationEntry, MolecularIonClockDescriptor,
    MolecularIonClockEngine, MolecularIonClockError, RelativisticRedshiftTelemetryEntry,
    FLAG_ALL_CLOCK_STAGES, MAX_MOLECULAR_CLOCK_LATENCY_NS, MOLECULAR_ION_CLOCK_MAGIC,
    MOLECULAR_ION_CLOCK_WIRE_LEN, PROFILE_CALCIUM_HYDRIDE_CAH_PLUS,
    PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE, PROFILE_NITROGEN_ION_N2_PLUS_RAMAN,
    PROFILE_STRONTIUM_FLUORIDE_SRF_PLUS,
};
use std::time::Instant;

fn sample_trap_entries(count: usize) -> Vec<IonTrapPotentialCalibrationEntry> {
    (0..count)
        .map(|i| IonTrapPotentialCalibrationEntry {
            ion_index: i as u32,
            secular_frequency_khz: 2_000 + ((i as u32 % 40) * 20),
            trap_rf_amplitude_volts: 400 + ((i as u16 % 30) * 10),
            micromotion_amplitude_nm: 15 + (i as u16 % 10),
            cryogenic_temperature_mk: 300 + (i as u16 % 50),
            entry_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_redshift_entries(count: usize) -> Vec<RelativisticRedshiftTelemetryEntry> {
    (0..count)
        .map(|i| RelativisticRedshiftTelemetryEntry {
            interrogation_epoch_bin: i as u16,
            fractional_shift_1e19: 12 + (i as i32 * 2),
            geodetic_height_delta_cm: 11 + (i as i32 * 2),
            allan_deviation_1e19: 5 + (i as u32),
            laser_coherence_ms: 1_000 + (i as u32 * 100),
            observation_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage146_molecular_ion_clock_lifecycle() {
    let master = make_test_clock_node(0x18);
    let reference = make_test_clock_node(0x28);

    let mut engine = MolecularIonClockEngine::new(0);

    let trap_entries = sample_trap_entries(64);
    let redshift_entries = sample_redshift_entries(8);

    let desc = engine
        .execute_full_clock_lifecycle(
            PROFILE_NITROGEN_ION_N2_PLUS_RAMAN,
            1,
            master,
            reference,
            &trap_entries,
            429,
            50,
            &redshift_entries,
            5,
            1,
        )
        .expect("Full molecular ion clock lifecycle should succeed");

    assert_eq!(desc.magic, MOLECULAR_ION_CLOCK_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_CLOCK_STAGES);
    assert_eq!(desc.clock_profile, PROFILE_NITROGEN_ION_N2_PLUS_RAMAN);
    assert_eq!(desc.clock_epoch, 1);
    assert_eq!(desc.sample_count, 64);
    assert_eq!(desc.clock_carrier_thz, 429);
    assert_eq!(desc.uhv_pressure_pico_torr, 50);
    assert_eq!(desc.fractional_instability_1e19, 5);
    assert_eq!(desc.redshift_sensitivity_cm, 1);
    assert!(desc.execution_latency_ns <= MAX_MOLECULAR_CLOCK_LATENCY_NS);

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), MOLECULAR_ION_CLOCK_WIRE_LEN);

    let parsed = MolecularIonClockDescriptor::from_wire_bytes(&wire)
        .expect("Wire deserialization should succeed");
    assert_eq!(desc, parsed);
}

#[test]
fn integration_stage146_molecular_ion_clock_tamper_matrix() {
    let master = make_test_clock_node(0x38);
    let reference = make_test_clock_node(0x48);

    let mut engine = MolecularIonClockEngine::new(0);

    let trap_entries = sample_trap_entries(64);
    let redshift_entries = sample_redshift_entries(4);

    let desc = engine
        .execute_full_clock_lifecycle(
            PROFILE_CALCIUM_HYDRIDE_CAH_PLUS,
            1,
            master,
            reference,
            &trap_entries,
            680,
            80,
            &redshift_entries,
            8,
            2,
        )
        .expect("Full lifecycle should succeed");

    let canonical_wire = desc.to_wire_bytes();

    // Wire length check
    assert!(matches!(
        MolecularIonClockDescriptor::from_wire_bytes(&canonical_wire[..239]),
        Err(MolecularIonClockError::WireLengthMismatch { .. })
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
        12,  // Sample count
        16,  // Carrier frequency THz
        20,  // Fractional instability
        24,  // Redshift sensitivity cm
        36,  // Master HGEI
        100, // Merkle root
        208, // Keyed MAC
    ];

    for &offset in &tamper_points {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0xAA;
        let result = MolecularIonClockDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }
}

#[test]
fn integration_stage146_molecular_ion_clock_latency_and_regression() {
    let master = make_test_clock_node(0x58);
    let reference = make_test_clock_node(0x68);

    let mut engine = MolecularIonClockEngine::new(0);

    let trap_entries = sample_trap_entries(128);
    let redshift_entries = sample_redshift_entries(16);

    let profiles = [
        PROFILE_NITROGEN_ION_N2_PLUS_RAMAN,
        PROFILE_CALCIUM_HYDRIDE_CAH_PLUS,
        PROFILE_STRONTIUM_FLUORIDE_SRF_PLUS,
        PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE,
    ];

    let mut current_epoch = 0;
    for &profile in &profiles {
        let next_epoch = current_epoch + 1;
        let start = Instant::now();

        let desc = engine
            .execute_full_clock_lifecycle(
                profile,
                next_epoch,
                master,
                reference,
                &trap_entries,
                550,
                100,
                &redshift_entries,
                10,
                3,
            )
            .expect("Lifecycle should succeed across all profiles");

        let duration = start.elapsed();
        assert!(
            duration.as_nanos() as u64 <= MAX_MOLECULAR_CLOCK_LATENCY_NS,
            "Execution latency must remain within 10ms SLO budget"
        );
        assert_eq!(desc.clock_profile, profile);
        assert_eq!(desc.clock_epoch, next_epoch);

        current_epoch = next_epoch;
    }

    // Attempt epoch regression
    let err = engine.execute_full_clock_lifecycle(
        PROFILE_NITROGEN_ION_N2_PLUS_RAMAN,
        current_epoch, // equal epoch is rejected
        master,
        reference,
        &trap_entries,
        550,
        100,
        &redshift_entries,
        10,
        3,
    );
    assert!(matches!(
        err,
        Err(MolecularIonClockError::NonMonotonicClockEpoch { .. })
    ));
}
