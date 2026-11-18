#![forbid(unsafe_code)]
//! # Stage 244: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Quantum-Classical Hybrid Optical Dynamic Slicing & Multiplexing Fabric Integration Tests
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/360/397/475, Stage 244
//! - CONF-226 Attestation Gate

use hyperii_hnx::space_ground_cv_hybrid_slicing_fabric::{
    make_test_hahs_node, HahsCrosstalkTelemetryEntry, HahsCvHybridSlicingEngine,
    HahsCvHybridSlicingError, HahsDescriptor, HahsSliceCalibrationEntry, FLAG_ALL_HAHS_STAGES,
    HAHS_HYBRID_SLICING_MAGIC, HAHS_HYBRID_SLICING_VERSION, HAHS_HYBRID_SLICING_WIRE_LEN,
    MAX_HAHS_LATENCY_NS, PROFILE_GEO_FEEDER_HIGH_DYNAMIC_RANGE_QUANTUM_CLASSICAL_TRUNK,
    PROFILE_HAPS_RELAY_SPATIAL_SPECTRAL_HYBRID_ISOLATION_MESH,
    PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
    PROFILE_MULTI_TENANT_DYNAMIC_OPTICAL_BANDWIDTH_SLICING_FABRIC,
};

fn sample_calibration(count: usize) -> Vec<HahsSliceCalibrationEntry> {
    (0..count)
        .map(|i| HahsSliceCalibrationEntry {
            slice_id: i as u32 + 1,
            optical_center_frequency_thz: 190 + ((i % 16) as u32),
            guard_band_width_ghz: 50 + ((i % 8) as u32) * 10,
            allocated_launch_power_dbm_scaled_100: 100 + ((i % 10) as i32) * 20,
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<HahsCrosstalkTelemetryEntry> {
    (0..count)
        .map(|i| HahsCrosstalkTelemetryEntry {
            slice_id: i as u32 + 1,
            raman_scattering_suppression_db_scaled_100: 4500 + ((i % 12) as u32) * 100,
            classical_coexistence_isolation_db_scaled_100: 6000 + ((i % 10) as u32) * 150,
            quantum_channel_excess_noise_permille: 10 + ((i % 8) as u32) * 3,
        })
        .collect()
}

#[test]
fn test_stage244_lifecycle_across_all_profiles() {
    let profiles = [
        PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
        PROFILE_HAPS_RELAY_SPATIAL_SPECTRAL_HYBRID_ISOLATION_MESH,
        PROFILE_GEO_FEEDER_HIGH_DYNAMIC_RANGE_QUANTUM_CLASSICAL_TRUNK,
        PROFILE_MULTI_TENANT_DYNAMIC_OPTICAL_BANDWIDTH_SLICING_FABRIC,
    ];

    let auth_key = [0x8Cu8; 32];
    let tx_master = make_test_hahs_node(0x81);
    let rx_target = make_test_hahs_node(0x82);

    for (idx, &profile) in profiles.iter().enumerate() {
        let mut engine = HahsCvHybridSlicingEngine::new(idx as u32).with_auth_key(auth_key);
        let calibration = sample_calibration(8);
        let telemetry = sample_telemetry(8);

        let (desc, wire) = engine
            .execute_full_hahs_lifecycle(
                profile,
                &calibration,
                &telemetry,
                (idx + 1) as u32,
                &tx_master,
                &rx_target,
            )
            .unwrap_or_else(|e| panic!("Failed profile {} lifecycle: {:?}", profile, e));

        assert_eq!(desc.magic, HAHS_HYBRID_SLICING_MAGIC);
        assert_eq!(desc.version, HAHS_HYBRID_SLICING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAHS_STAGES);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, (idx + 1) as u32);
        assert_eq!(desc.evaluated_slices_count, 8);
        assert!(desc.mean_raman_scattering_suppression_db_scaled_100 >= 2000);
        assert!(desc.mean_classical_coexistence_isolation_db_scaled_100 >= 3000);
        assert!(desc.mean_quantum_channel_excess_noise_permille >= 1);
        assert!(desc.mean_classical_data_throughput_gbps >= 10);
        assert!(desc.mean_dynamic_slicing_reconfiguration_us >= 1);
        assert!(desc.mean_hybrid_availability_permille >= 900);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);
        assert!(desc.execution_latency_ns <= MAX_HAHS_LATENCY_NS);

        assert_eq!(wire.len(), HAHS_HYBRID_SLICING_WIRE_LEN);

        let decoded =
            HahsDescriptor::from_wire_bytes(&wire, &auth_key).expect("Valid wire decoding failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(decoded.profile_id, desc.profile_id);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}

#[test]
fn test_stage244_tamper_rejection_matrix() {
    let auth_key = [0x66u8; 32];
    let tx_master = make_test_hahs_node(0x91);
    let rx_target = make_test_hahs_node(0x92);

    let mut engine = HahsCvHybridSlicingEngine::new(0).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    let (_desc, wire) = engine
        .execute_full_hahs_lifecycle(
            PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
            &calibration,
            &telemetry,
            1,
            &tx_master,
            &rx_target,
        )
        .expect("Lifecycle execution failed");

    // 16-point tamper rejection matrix across various offsets
    let offsets = [
        0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 112, 144, 176, 208, 239,
    ];

    for &offset in &offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xAA;
        let result = HahsDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            result.is_err(),
            "Expected failure for tampering at offset {}",
            offset
        );
    }
}

#[test]
fn test_stage244_monotonic_epoch_and_edge_cases() {
    let auth_key = [0x99u8; 32];
    let tx_master = make_test_hahs_node(0xA1);
    let rx_target = make_test_hahs_node(0xA2);

    let mut engine = HahsCvHybridSlicingEngine::new(10).with_auth_key(auth_key);
    let calibration = sample_calibration(4);
    let telemetry = sample_telemetry(4);

    // Non-monotonic epoch check (10 -> 10 should fail)
    let res_equal = engine.execute_full_hahs_lifecycle(
        PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
        &calibration,
        &telemetry,
        10,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_equal,
        Err(HahsCvHybridSlicingError::NonMonotonicEpoch {
            current: 10,
            next: 10
        })
    ));

    // Non-monotonic epoch check (10 -> 9 should fail)
    let res_lesser = engine.execute_full_hahs_lifecycle(
        PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
        &calibration,
        &telemetry,
        9,
        &tx_master,
        &rx_target,
    );
    assert!(matches!(
        res_lesser,
        Err(HahsCvHybridSlicingError::NonMonotonicEpoch {
            current: 10,
            next: 9
        })
    ));

    // Endpoint collision check
    let res_collision = engine.execute_full_hahs_lifecycle(
        PROFILE_LEO_GROUND_COEXISTING_CVQKD_CLASSICAL_DWDM_SLICING,
        &calibration,
        &telemetry,
        11,
        &tx_master,
        &tx_master,
    );
    assert!(matches!(
        res_collision,
        Err(HahsCvHybridSlicingError::EndpointIdentityCollision)
    ));
}
