#![forbid(unsafe_code)]
//! Integration tests for Stage 135: Superconducting Nanowire Single-Photon Detector (SNSPD) Low-Jitter Quantum Clock Synchronization Engine.

use hyperii_crypto::snspd_quantum_clock::{
    ClockDriftCorrectionEntry, PhotonDetectionRecord, SnspdQuantumClockDescriptor,
    SnspdQuantumClockEngine, SnspdQuantumClockError, MAX_SNSPD_CLOCK_LATENCY_NS,
    MAX_TIMING_JITTER_PS, MIN_PHOTON_DETECTIONS, PROFILE_CRYOGENIC_NBN_MEANDER,
    PROFILE_DUAL_POLARIZATION_BALANCED, PROFILE_MG_B2_HIGH_TEMPERATURE,
    PROFILE_WSI_HIGH_EFFICIENCY, SNSPD_QUANTUM_CLOCK_MAGIC, SNSPD_QUANTUM_CLOCK_WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_detections(count: usize) -> Vec<PhotonDetectionRecord> {
    (0..count)
        .map(|i| PhotonDetectionRecord {
            detection_index: i as u32,
            arrival_timestamp_ps: 1_000_000_000 + (i as u64 * 40_000),
            snspd_channel_id: ((i % 16) + 1) as u16,
            pulse_amplitude_mv: 400 + ((i % 10) as u16 * 10),
            detector_temperature_mk: 850 + ((i % 5) as u32 * 50),
            photon_arrival_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_corrections(count: usize) -> Vec<ClockDriftCorrectionEntry> {
    (0..count)
        .map(|i| ClockDriftCorrectionEntry {
            phase_offset_ps: ((i as i32 % 5) - 2),
            frequency_drift_ppb: ((i as i32 % 3) - 1),
            correction_slew_rate_fs_per_sec: 100 + (i as u32 * 20),
            correction_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage135_snspd_quantum_clock_lifecycle() {
    let mut engine = SnspdQuantumClockEngine::new(0);
    let master = make_hgei(0x11);
    let slave = make_hgei(0x22);

    let detections = sample_detections(64);
    let corrections = sample_corrections(4);

    // Epoch 1: Cryogenic NbN Meander
    let (desc1, wire1) = engine
        .execute_full_snspd_quantum_clock(
            1,
            PROFILE_CRYOGENIC_NBN_MEANDER,
            &detections,
            &corrections,
            350, // 350 fs/s
            120, // 120 mHz dark counts
            &master.0,
            &slave.0,
        )
        .expect("epoch 1");
    assert_eq!(desc1.sync_epoch, 1);
    assert_eq!(desc1.clock_profile, PROFILE_CRYOGENIC_NBN_MEANDER);
    assert_eq!(desc1.photon_detections, 64);
    assert!(desc1.timing_jitter_ps <= MAX_TIMING_JITTER_PS);
    assert_eq!(desc1.magic, SNSPD_QUANTUM_CLOCK_MAGIC);
    let decoded1 = SnspdQuantumClockDescriptor::from_wire_bytes(&wire1).expect("decode 1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: WSi High Efficiency
    let (desc2, wire2) = engine
        .execute_full_snspd_quantum_clock(
            2,
            PROFILE_WSI_HIGH_EFFICIENCY,
            &detections,
            &corrections,
            650,
            300,
            &master.0,
            &slave.0,
        )
        .expect("epoch 2");
    assert_eq!(desc2.sync_epoch, 2);
    assert_eq!(desc2.clock_profile, PROFILE_WSI_HIGH_EFFICIENCY);
    assert_ne!(
        desc1.post_sync_clock_state_root,
        desc2.post_sync_clock_state_root
    );
    let decoded2 = SnspdQuantumClockDescriptor::from_wire_bytes(&wire2).expect("decode 2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: MgB2 High Temperature
    let (desc3, wire3) = engine
        .execute_full_snspd_quantum_clock(
            3,
            PROFILE_MG_B2_HIGH_TEMPERATURE,
            &detections,
            &corrections,
            800,
            450,
            &master.0,
            &slave.0,
        )
        .expect("epoch 3");
    assert_eq!(desc3.sync_epoch, 3);
    assert_eq!(desc3.clock_profile, PROFILE_MG_B2_HIGH_TEMPERATURE);
    assert_ne!(
        desc2.post_sync_clock_state_root,
        desc3.post_sync_clock_state_root
    );
    let decoded3 = SnspdQuantumClockDescriptor::from_wire_bytes(&wire3).expect("decode 3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Dual-Polarization Balanced
    let (desc4, wire4) = engine
        .execute_full_snspd_quantum_clock(
            4,
            PROFILE_DUAL_POLARIZATION_BALANCED,
            &detections,
            &corrections,
            200,
            90,
            &master.0,
            &slave.0,
        )
        .expect("epoch 4");
    assert_eq!(desc4.sync_epoch, 4);
    assert_eq!(desc4.clock_profile, PROFILE_DUAL_POLARIZATION_BALANCED);
    assert_eq!(desc4.timing_jitter_ps, 8);
    let decoded4 = SnspdQuantumClockDescriptor::from_wire_bytes(&wire4).expect("decode 4");
    assert_eq!(decoded4, desc4);

    // Non-monotonic epoch rejection
    let stale_attempt = engine.execute_full_snspd_quantum_clock(
        3,
        PROFILE_CRYOGENIC_NBN_MEANDER,
        &detections,
        &corrections,
        350,
        120,
        &master.0,
        &slave.0,
    );
    assert!(matches!(
        stale_attempt,
        Err(SnspdQuantumClockError::NonMonotonicSyncEpoch { .. })
    ));
}

#[test]
fn integration_stage135_snspd_quantum_clock_16_point_tamper_matrix() {
    let mut engine = SnspdQuantumClockEngine::new(50);
    let master = make_hgei(0x33);
    let slave = make_hgei(0x44);

    let detections = sample_detections(64);
    let corrections = sample_corrections(4);

    let (_desc, wire) = engine
        .execute_full_snspd_quantum_clock(
            51,
            PROFILE_CRYOGENIC_NBN_MEANDER,
            &detections,
            &corrections,
            500,
            250,
            &master.0,
            &slave.0,
        )
        .expect("setup ok");

    assert_eq!(wire.len(), SNSPD_QUANTUM_CLOCK_WIRE_LEN);

    // 16 critical tamper offsets across all wire segments
    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        7,   // Profile byte
        10,  // Sync Epoch byte
        14,  // Photon Detections byte
        18,  // Timing Jitter byte
        22,  // Clock Drift byte
        26,  // Dark Count Rate byte
        38,  // Master HGEI byte
        70,  // Slave HGEI byte
        105, // Detection Merkle Root byte
        135, // Drift Digest byte
        165, // Post-Sync Root byte
        210, // MAC byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let result = SnspdQuantumClockDescriptor::from_wire_bytes(&tampered);
        assert!(
            result.is_err(),
            "Expected tamper at byte offset {offset} to be rejected"
        );
    }
}

#[test]
fn integration_stage135_snspd_quantum_clock_latency_slo_and_regression_enforcement() {
    let mut engine = SnspdQuantumClockEngine::new(100);
    let master = make_hgei(0x77);
    let slave = make_hgei(0x88);

    let detections = sample_detections(MIN_PHOTON_DETECTIONS as usize);
    let corrections = sample_corrections(2);

    let (desc, wire) = engine
        .execute_full_snspd_quantum_clock(
            101,
            PROFILE_CRYOGENIC_NBN_MEANDER,
            &detections,
            &corrections,
            300,
            100,
            &master.0,
            &slave.0,
        )
        .expect("exec ok");

    assert!(
        desc.execution_latency_ns <= MAX_SNSPD_CLOCK_LATENCY_NS,
        "Execution latency {} ns must not exceed SLO {} ns",
        desc.execution_latency_ns,
        MAX_SNSPD_CLOCK_LATENCY_NS
    );

    // Verify identical endpoints rejection
    let identical_attempt = engine.execute_full_snspd_quantum_clock(
        102,
        PROFILE_CRYOGENIC_NBN_MEANDER,
        &detections,
        &corrections,
        300,
        100,
        &master.0,
        &master.0,
    );
    assert!(matches!(
        identical_attempt,
        Err(SnspdQuantumClockError::IdenticalEndpoints)
    ));

    // Verify wire length constancy
    assert_eq!(wire.len(), 240);
}
