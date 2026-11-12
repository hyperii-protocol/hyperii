#![forbid(unsafe_code)]
//! Integration tests for Stage 145: Phononic Topological Waveguide Quantum Acoustic Bus & Acoustic Beam Splitter Engine.

use hyperii_crypto::{
    make_test_phononic_node, AcousticBeamSplitterTelemetryEntry,
    PhononicDispersionCalibrationEntry, PhononicTopologicalWaveguideDescriptor,
    PhononicTopologicalWaveguideEngine, PhononicTopologicalWaveguideError,
    FLAG_ALL_PHONONIC_STAGES, MAX_PHONONIC_LATENCY_NS, PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC,
    PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN, PROFILE_ALUMINUM_NITRIDE_LAMB_WAVE,
    PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC, PROFILE_LITHIUM_NIOBATE_PIEZO_SAW,
    PROFILE_SILICON_PHONONIC_CRYSTAL_MEMBRANE,
};
use std::time::Instant;

fn sample_dispersion_entries(count: usize) -> Vec<PhononicDispersionCalibrationEntry> {
    (0..count)
        .map(|i| PhononicDispersionCalibrationEntry {
            site_index: i as u32,
            acoustic_frequency_mhz: 3_800 + ((i as u32 % 30) * 40),
            group_velocity_m_per_s: 3_400 + ((i as u32 % 15) * 30),
            topological_bandgap_khz: 500_000 + ((i as u32 % 20) * 10_000),
            valley_chern_index_permille: 1_000,
            site_digest: [(((i + 1) * 39) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_routing_entries(count: usize) -> Vec<AcousticBeamSplitterTelemetryEntry> {
    (0..count)
        .map(|i| AcousticBeamSplitterTelemetryEntry {
            junction_id: i as u16,
            splitting_ratio_permille: 500,
            insertion_loss_mdb: 90 + (i as u16 % 15),
            backscatter_suppression_db: 70 + (i as u16 % 8),
            phonon_coherence_us: 2_000 + ((i as u32 % 15) * 80),
            junction_digest: [(((i + 1) * 47) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage145_phononic_waveguide_lifecycle() {
    let source = make_test_phononic_node(0x18);
    let dest = make_test_phononic_node(0x28);

    let mut engine = PhononicTopologicalWaveguideEngine::new(0);

    let disp_entries = sample_dispersion_entries(64);
    let routing_entries = sample_routing_entries(8);

    let desc = engine
        .execute_full_phononic_lifecycle(
            PROFILE_LITHIUM_NIOBATE_PIEZO_SAW,
            1,
            source,
            dest,
            &disp_entries,
            3_800,
            500_000,
            &routing_entries,
            90,
            70,
        )
        .expect("Full phononic waveguide lifecycle should succeed");

    assert_eq!(desc.magic, PHONONIC_TOPOLOGICAL_WAVEGUIDE_MAGIC);
    assert_eq!(desc.flags, FLAG_ALL_PHONONIC_STAGES);
    assert_eq!(desc.waveguide_profile, PROFILE_LITHIUM_NIOBATE_PIEZO_SAW);
    assert_eq!(desc.waveguide_epoch, 1);
    assert_eq!(desc.site_count, 64);
    assert_eq!(desc.acoustic_frequency_mhz, 3_800);
    assert_eq!(desc.topological_bandgap_khz, 500_000);
    assert_eq!(desc.insertion_loss_mdb, 90);
    assert_eq!(desc.backscatter_suppression_db, 70);
    assert!(desc.execution_latency_ns <= MAX_PHONONIC_LATENCY_NS);

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), PHONONIC_TOPOLOGICAL_WAVEGUIDE_WIRE_LEN);

    let parsed = PhononicTopologicalWaveguideDescriptor::from_wire_bytes(&wire)
        .expect("Wire deserialization should succeed");
    assert_eq!(desc, parsed);
}

#[test]
fn integration_stage145_phononic_waveguide_tamper_matrix() {
    let source = make_test_phononic_node(0x38);
    let dest = make_test_phononic_node(0x48);

    let mut engine = PhononicTopologicalWaveguideEngine::new(0);

    let disp_entries = sample_dispersion_entries(32);
    let routing_entries = sample_routing_entries(4);

    let desc = engine
        .execute_full_phononic_lifecycle(
            PROFILE_SILICON_PHONONIC_CRYSTAL_MEMBRANE,
            1,
            source,
            dest,
            &disp_entries,
            4_200,
            600_000,
            &routing_entries,
            110,
            60,
        )
        .expect("Full lifecycle should succeed");

    let canonical_wire = desc.to_wire_bytes();

    // Wire length check
    assert!(matches!(
        PhononicTopologicalWaveguideDescriptor::from_wire_bytes(&canonical_wire[..239]),
        Err(PhononicTopologicalWaveguideError::WireLengthMismatch { .. })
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
        12,  // Site count
        16,  // Acoustic freq
        20,  // Bandgap
        24,  // Insertion loss
        36,  // Source HGEI
        100, // Merkle root
        208, // Keyed MAC
    ];

    for &offset in &tamper_points {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x55;
        let result = PhononicTopologicalWaveguideDescriptor::from_wire_bytes(&corrupted);
        assert!(
            result.is_err(),
            "Tamper at byte offset {offset} must be rejected"
        );
    }
}

#[test]
fn integration_stage145_phononic_waveguide_latency_and_regression() {
    let source = make_test_phononic_node(0x58);
    let dest = make_test_phononic_node(0x68);

    let mut engine = PhononicTopologicalWaveguideEngine::new(0);

    let disp_entries = sample_dispersion_entries(128);
    let routing_entries = sample_routing_entries(16);

    let profiles = [
        PROFILE_LITHIUM_NIOBATE_PIEZO_SAW,
        PROFILE_SILICON_PHONONIC_CRYSTAL_MEMBRANE,
        PROFILE_ALUMINUM_NITRIDE_LAMB_WAVE,
        PROFILE_GALLIUM_ARSENIDE_OPTOACOUSTIC,
    ];

    let mut current_epoch = 0;
    for &profile in &profiles {
        let next_epoch = current_epoch + 1;
        let start = Instant::now();

        let desc = engine
            .execute_full_phononic_lifecycle(
                profile,
                next_epoch,
                source,
                dest,
                &disp_entries,
                3_000,
                350_000,
                &routing_entries,
                100,
                75,
            )
            .expect("Lifecycle should succeed across all profiles");

        let duration = start.elapsed();
        assert!(
            duration.as_nanos() as u64 <= MAX_PHONONIC_LATENCY_NS,
            "Execution latency must remain within 10ms SLO budget"
        );
        assert_eq!(desc.waveguide_profile, profile);
        assert_eq!(desc.waveguide_epoch, next_epoch);

        current_epoch = next_epoch;
    }

    // Attempt epoch regression
    let err = engine.execute_full_phononic_lifecycle(
        PROFILE_LITHIUM_NIOBATE_PIEZO_SAW,
        current_epoch, // equal epoch is rejected
        source,
        dest,
        &disp_entries,
        3_000,
        350_000,
        &routing_entries,
        100,
        75,
    );
    assert!(matches!(
        err,
        Err(PhononicTopologicalWaveguideError::NonMonotonicPhononicEpoch { .. })
    ));
}
