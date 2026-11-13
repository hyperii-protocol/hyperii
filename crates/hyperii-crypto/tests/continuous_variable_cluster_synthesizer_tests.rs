#![forbid(unsafe_code)]
//! Integration tests for Stage 167: Continuous-Variable Cluster-State Multimode Squeezed Frequency Comb Synthesizer & Fault-Tolerant Quantum Router Engine.

use std::time::Instant;

use hyperii_crypto::{
    make_test_cv_cluster_node, ContinuousVariableClusterDescriptor,
    ContinuousVariableClusterEngine, ContinuousVariableClusterError, CvClusterModeCalibrationEntry,
    CvNullifierTelemetryEntry, CONTINUOUS_VARIABLE_CLUSTER_MAGIC,
    CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN, FLAG_ALL_CV_CLUSTER_STAGES, MAX_CV_CLUSTER_LATENCY_NS,
    MIN_COMB_REPETITION_RATE_MHZ, MIN_CV_CLUSTER_MODES, PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
    PROFILE_2D_CYLINDRICAL_LATTICE_CV_CLUSTER, PROFILE_CRYOGENIC_MICROWAVE_CV_CLUSTER_FABRY_PEROT,
    PROFILE_HYPERCUBIC_FAULT_TOLERANT_CV_ROUTER,
};

fn sample_calibrations(count: usize) -> Vec<CvClusterModeCalibrationEntry> {
    (0..count)
        .map(|i| CvClusterModeCalibrationEntry {
            mode_index: i as u32,
            pump_power_mw: 120 + ((i as u32 % 20) * 10),
            repetition_rate_mhz: 1_000 + ((i as u32 % 15) * 50),
            homodyne_efficiency_permille: 975 + ((i as u32 % 10) * 2),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<CvNullifierTelemetryEntry> {
    (0..count)
        .map(|i| CvNullifierTelemetryEntry {
            mode_index: i as u32,
            nullifier_squeezing_centidb: 1_150 + ((i as u32 % 15) * 25),
            operating_temp_mk: 290_000 + ((i as u32 % 10) * 1_000),
            cluster_fidelity_permille: 980 + (i as u32 % 10),
        })
        .collect()
}

#[test]
fn integration_stage167_cv_cluster_lifecycle() {
    let source_node = make_test_cv_cluster_node(0x12);
    let target_node = make_test_cv_cluster_node(0x23);

    let seed_key = [0x5Eu8; 32];
    let engine = ContinuousVariableClusterEngine::new(&seed_key);

    let profiles = [
        PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
        PROFILE_2D_CYLINDRICAL_LATTICE_CV_CLUSTER,
        PROFILE_HYPERCUBIC_FAULT_TOLERANT_CV_ROUTER,
        PROFILE_CRYOGENIC_MICROWAVE_CV_CLUSTER_FABRY_PEROT,
    ];

    let mut prev_root = [0x4Cu8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibrations(32);
        let (merkle, mean_rep, mean_power, mean_eff) = engine
            .execute_step1_calibrate_cv_modes(profile, &cals)
            .expect("Step 1 must succeed");
        assert_ne!(merkle, [0u8; 32]);

        let telemetry = sample_telemetry(32);
        let (digest, mean_sq, mean_temp, mean_fid) = engine
            .execute_step2_measure_nullifier_squeezing(&telemetry)
            .expect("Step 2 must succeed");
        assert_ne!(digest, [0u8; 32]);

        let start_time = Instant::now();
        let desc = engine
            .execute_step3_verify_cv_state_and_latch(
                epoch - 1,
                epoch,
                profile,
                source_node,
                target_node,
                32,
                mean_rep,
                mean_sq,
                mean_power,
                mean_eff,
                mean_temp,
                mean_fid,
                merkle,
                digest,
                prev_root,
                start_time,
            )
            .expect("Step 3 must succeed");

        assert_eq!(desc.magic, CONTINUOUS_VARIABLE_CLUSTER_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.flags, FLAG_ALL_CV_CLUSTER_STAGES);
        assert!(desc.execution_latency_ns <= MAX_CV_CLUSTER_LATENCY_NS);

        let wire_bytes = desc.to_bytes();
        assert_eq!(wire_bytes.len(), CONTINUOUS_VARIABLE_CLUSTER_WIRE_LEN);

        let parsed = ContinuousVariableClusterDescriptor::from_bytes(&wire_bytes, engine.mac_key())
            .expect("Wire roundtrip must succeed");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_state_root;
    }
}

#[test]
fn integration_stage167_cv_cluster_16_point_tamper_matrix() {
    let source_node = make_test_cv_cluster_node(0x34);
    let target_node = make_test_cv_cluster_node(0x45);

    let seed_key = [0x8Fu8; 32];
    let engine = ContinuousVariableClusterEngine::new(&seed_key);

    let cals = sample_calibrations(16);
    let (merkle, rep, power, eff) = engine
        .execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &cals)
        .unwrap();

    let telemetry = sample_telemetry(16);
    let (digest, sq, temp, fid) = engine
        .execute_step2_measure_nullifier_squeezing(&telemetry)
        .unwrap();

    let desc = engine
        .execute_step3_verify_cv_state_and_latch(
            1,
            2,
            PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
            source_node,
            target_node,
            16,
            rep,
            sq,
            power,
            eff,
            temp,
            fid,
            merkle,
            digest,
            [0x66u8; 32],
            Instant::now(),
        )
        .unwrap();

    let canonical = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic [0..4]
        4,   // Version
        5,   // Flags
        6,   // Profile ID [6..8]
        8,   // Epoch [8..12]
        12,  // Cluster modes [12..16]
        16,  // Repetition rate [16..20]
        20,  // Nullifier squeezing [20..24]
        24,  // Pump power [24..28]
        28,  // Homodyne efficiency [28..32]
        32,  // Operating temp [32..36]
        36,  // Cluster fidelity [36..40]
        48,  // Tx master identity [48..80]
        80,  // Rx target identity [80..112]
        112, // Merkle root [112..144]
        176, // State root [176..208]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical;
        corrupted[offset] ^= 0xAA;
        assert!(
            ContinuousVariableClusterDescriptor::from_bytes(&corrupted, engine.mac_key()).is_err(),
            "Tamper offset {} must be caught and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage167_cv_cluster_edge_cases_and_conformance() {
    let source_node = make_test_cv_cluster_node(0x56);
    let target_node = make_test_cv_cluster_node(0x67);

    let seed_key = [0x90u8; 32];
    let engine = ContinuousVariableClusterEngine::new(&seed_key);

    // 1. Boundary check: Minimum cluster modes
    let min_cals = sample_calibrations(MIN_CV_CLUSTER_MODES as usize);
    let (min_merkle, _, _, _) = engine
        .execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &min_cals)
        .expect("Min cluster modes must be valid");
    assert_ne!(min_merkle, [0u8; 32]);

    // 2. Reject unknown profile
    assert!(matches!(
        engine.execute_step1_calibrate_cv_modes(999, &min_cals),
        Err(ContinuousVariableClusterError::UnknownProfile(999))
    ));

    // 3. Reject below min repetition rate (< 10 MHz)
    let invalid_cals = vec![
        CvClusterModeCalibrationEntry {
            mode_index: 0,
            pump_power_mw: 100,
            repetition_rate_mhz: MIN_COMB_REPETITION_RATE_MHZ - 1,
            homodyne_efficiency_permille: 950,
        };
        16
    ];
    assert!(matches!(
        engine
            .execute_step1_calibrate_cv_modes(PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB, &invalid_cals),
        Err(ContinuousVariableClusterError::InvalidRepetitionRate { .. })
    ));

    // 4. Reject endpoint collision
    let telemetry = sample_telemetry(16);
    let (digest, sq, temp, fid) = engine
        .execute_step2_measure_nullifier_squeezing(&telemetry)
        .unwrap();

    assert!(matches!(
        engine.execute_step3_verify_cv_state_and_latch(
            1,
            2,
            PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
            source_node,
            source_node, // Same node
            16,
            1_000,
            sq,
            150,
            980,
            temp,
            fid,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(ContinuousVariableClusterError::EndpointCollision(_))
    ));

    // 5. Reject non-monotonic epoch
    assert!(matches!(
        engine.execute_step3_verify_cv_state_and_latch(
            10,
            9, // Non-monotonic
            PROFILE_1D_DUAL_RAIL_CV_CLUSTER_COMB,
            source_node,
            target_node,
            16,
            1_000,
            sq,
            150,
            980,
            temp,
            fid,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(ContinuousVariableClusterError::NonMonotonicEpoch { .. })
    ));
}
