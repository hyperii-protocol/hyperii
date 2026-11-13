#![forbid(unsafe_code)]
//! # Stage 171 Integration Tests: Superconducting Nanowire Single-Photon Detector (SNSPD) Multi-Element Array & High-Count-Rate Low-Jitter Quantum Timing Receiver Mesh Engine
//!
//! Master Specification Chapter 3, 155, Table 13.6 (`CONF-153`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).

use hyperii_crypto::snspd_array_receiver::{
    make_test_snspd_array_node, SnspdArrayReceiverDescriptor, SnspdArrayReceiverEngine,
    SnspdArrayReceiverError, SnspdElementCalibrationEntry, SnspdTimingTelemetryEntry,
    FLAG_ALL_SNSPD_ARRAY_STAGES, MAX_SNSPD_ARRAY_LATENCY_NS,
    PROFILE_MOLYBDENUM_SILICIDE_MOSI_HIGH_SPEED_STRIPLINE,
    PROFILE_NIOBIUM_NITRIDE_NBN_MEANDER_FOCAL_PLANE,
    PROFILE_NIOBIUM_TITANIUM_NITRIDE_NBTIN_MULTI_ELEMENT,
    PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY, SNSPD_ARRAY_RECEIVER_MAGIC,
    SNSPD_ARRAY_RECEIVER_VERSION, SNSPD_ARRAY_RECEIVER_WIRE_LEN,
};

fn generate_test_calibrations(count: usize) -> Vec<SnspdElementCalibrationEntry> {
    (0..count)
        .map(|i| SnspdElementCalibrationEntry {
            element_index: i as u32,
            bias_current_ua: 15 + ((i % 10) as u32) * 2,
            critical_current_ua: 35 + ((i % 10) as u32) * 2,
            system_detection_efficiency_permille: 960 + ((i % 30) as u32),
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<SnspdTimingTelemetryEntry> {
    (0..count)
        .map(|i| SnspdTimingTelemetryEntry {
            element_index: i as u32,
            timing_jitter_ps: 7 + ((i % 5) as u32),
            dark_count_rate_hz: 10 + ((i % 15) as u32),
            dead_time_ps: 1500 + ((i % 200) as u32),
            max_count_rate_mhz: 2500 + ((i % 300) as u32),
        })
        .collect()
}

#[test]
fn integration_stage171_snspd_array_lifecycle() {
    let profiles = [
        PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
        PROFILE_NIOBIUM_NITRIDE_NBN_MEANDER_FOCAL_PLANE,
        PROFILE_NIOBIUM_TITANIUM_NITRIDE_NBTIN_MULTI_ELEMENT,
        PROFILE_MOLYBDENUM_SILICIDE_MOSI_HIGH_SPEED_STRIPLINE,
    ];

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = SnspdArrayReceiverEngine::new((idx as u32) * 10);
        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);
        let tx = make_test_snspd_array_node(0x10 + idx as u8);
        let rx = make_test_snspd_array_node(0x50 + idx as u8);

        let target_epoch = (idx as u32) * 10 + 1;
        let (desc, wire) = engine
            .execute_full_snspd_array_lifecycle(
                profile,
                &calibrations,
                &telemetry,
                750,
                target_epoch,
                &tx,
                &rx,
            )
            .expect("Stage 171 SNSPD Array lifecycle must succeed");

        assert_eq!(desc.magic, SNSPD_ARRAY_RECEIVER_MAGIC);
        assert_eq!(desc.version, SNSPD_ARRAY_RECEIVER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNSPD_ARRAY_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, target_epoch);
        assert_eq!(desc.element_count, 32);
        assert_eq!(desc.operating_temp_mk, 750);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);
        assert!(desc.execution_latency_ns <= MAX_SNSPD_ARRAY_LATENCY_NS);

        assert_eq!(wire.len(), SNSPD_ARRAY_RECEIVER_WIRE_LEN);
        let parsed = SnspdArrayReceiverDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, parsed);
    }
}

#[test]
fn integration_stage171_snspd_array_16_point_tamper_matrix() {
    let mut engine = SnspdArrayReceiverEngine::new(0);
    let calibrations = generate_test_calibrations(16);
    let telemetry = generate_test_telemetry(16);
    let tx = make_test_snspd_array_node(0xAA);
    let rx = make_test_snspd_array_node(0xBB);

    let (_desc, canonical_wire) = engine
        .execute_full_snspd_array_lifecycle(
            PROFILE_NIOBIUM_TITANIUM_NITRIDE_NBTIN_MULTI_ELEMENT,
            &calibrations,
            &telemetry,
            850,
            1,
            &tx,
            &rx,
        )
        .expect("Lifecycle execution failed");

    let tamper_offsets: [usize; 16] = [
        0,   // Point 1: Magic byte 0
        2,   // Point 2: Magic byte 2
        4,   // Point 3: Protocol version
        5,   // Point 4: Flags
        6,   // Point 5: Profile ID
        8,   // Point 6: Epoch
        12,  // Point 7: Element count
        16,  // Point 8: Bias current
        20,  // Point 9: Detection efficiency
        24,  // Point 10: Timing jitter
        28,  // Point 11: Dark count rate
        32,  // Point 12: Max count rate
        36,  // Point 13: Operating temperature
        48,  // Point 14: TX master HGEI
        80,  // Point 15: RX target HGEI
        224, // Point 16: Keyed BLAKE3 MAC
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical_wire;
        corrupted[offset] ^= 0x7F;
        let res = SnspdArrayReceiverDescriptor::from_wire_bytes(&corrupted);
        assert!(
            res.is_err(),
            "Corruption at offset {offset} must fail integrity verification"
        );
    }
}

#[test]
fn integration_stage171_snspd_array_edge_cases_and_conformance() {
    let mut engine = SnspdArrayReceiverEngine::new(10);
    let calibrations = generate_test_calibrations(8);
    let telemetry = generate_test_telemetry(8);
    let tx = make_test_snspd_array_node(0x01);
    let rx = make_test_snspd_array_node(0x02);

    // 1. Unknown profile rejection
    assert!(matches!(
        engine.step1_calibrate_array_elements(0, &calibrations),
        Err(SnspdArrayReceiverError::UnknownProfile(0))
    ));
    assert!(matches!(
        engine.step1_calibrate_array_elements(5, &calibrations),
        Err(SnspdArrayReceiverError::UnknownProfile(5))
    ));

    // 2. Out of sequence rejection
    assert!(matches!(
        engine.step2_measure_timing_jitter(&telemetry, 800),
        Err(SnspdArrayReceiverError::StepOutOfSequence {
            expected_step: 1,
            actual_step: 0
        })
    ));

    // Execute Step 1
    engine
        .step1_calibrate_array_elements(
            PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
            &calibrations,
        )
        .expect("Step 1 must succeed");

    // 3. Step 3 before Step 2 rejection
    assert!(matches!(
        engine.step3_latch_receiver_state(11, &tx, &rx),
        Err(SnspdArrayReceiverError::StepOutOfSequence {
            expected_step: 2,
            actual_step: 1
        })
    ));

    // 4. Invalid operating temperature in Step 2
    assert!(matches!(
        engine.step2_measure_timing_jitter(&telemetry, 5000),
        Err(SnspdArrayReceiverError::InvalidOperatingTemperature { .. })
    ));

    // Execute Step 2
    engine
        .step2_measure_timing_jitter(&telemetry, 800)
        .expect("Step 2 must succeed");

    // 5. Non-monotonic epoch progression rejection
    assert!(matches!(
        engine.step3_latch_receiver_state(10, &tx, &rx),
        Err(SnspdArrayReceiverError::NonMonotonicEpoch {
            previous: 10,
            current: 10
        })
    ));
    assert!(matches!(
        engine.step3_latch_receiver_state(9, &tx, &rx),
        Err(SnspdArrayReceiverError::NonMonotonicEpoch {
            previous: 10,
            current: 9
        })
    ));

    // 6. Identical endpoints rejection
    assert!(matches!(
        engine.step3_latch_receiver_state(11, &tx, &tx),
        Err(SnspdArrayReceiverError::IdenticalEndpoints)
    ));

    // Successful completion
    let (desc, wire) = engine
        .step3_latch_receiver_state(11, &tx, &rx)
        .expect("Step 3 must succeed");
    assert_eq!(desc.epoch, 11);
    assert_eq!(wire.len(), SNSPD_ARRAY_RECEIVER_WIRE_LEN);
}
