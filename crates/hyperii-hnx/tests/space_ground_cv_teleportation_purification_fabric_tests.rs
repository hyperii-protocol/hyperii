#![forbid(unsafe_code)]
//! Integration Tests for Stage 250: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Capacity Quantum State Teleportation & Entanglement Purification Mesh Fabric (`HATP`)
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/397/481
//! - Conformance: CONF-232 (IETF draft-hyperii-core-protocol-03)

use hyperii_hnx::space_ground_cv_teleportation_purification_fabric::{
    make_test_hatp_channel, HatpCvTeleportationPurificationEngine,
    HatpCvTeleportationPurificationError, HatpDescriptor, HatpTeleportationTelemetryEntry,
    HATP_TELEPORTATION_MAGIC, HATP_TELEPORTATION_WIRE_LEN, MAX_HATP_LATENCY_NS,
    PROFILE_ATMOSPHERIC_TURBULENCE_IMMUNE_PURIFICATION_FABRIC,
    PROFILE_INTER_ORBITAL_QUANTUM_MEMORY_SWAPPING_MESH,
    PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
    PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_CLOUD_GATEWAY,
};

#[test]
fn test_hatp_all_operational_profiles_lifecycle() {
    let profiles = [
        (
            PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
            250,
            1200,
        ),
        (
            PROFILE_INTER_ORBITAL_QUANTUM_MEMORY_SWAPPING_MESH,
            120,
            3500,
        ),
        (
            PROFILE_ATMOSPHERIC_TURBULENCE_IMMUNE_PURIFICATION_FABRIC,
            450,
            850,
        ),
        (
            PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_CLOUD_GATEWAY,
            180,
            5000,
        ),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_delay, exp_throughput)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine =
            HatpCvTeleportationPurificationEngine::new(epoch - 1).with_auth_key(auth_key);

        let channels: Vec<_> = (1..=20).map(make_test_hatp_channel).collect();
        let telemetry: Vec<_> = (1..=20)
            .map(|i| HatpTeleportationTelemetryEntry {
                channel_id: i,
                teleported_fidelity_permille: 960 + (i % 8) * 4,
                homodyne_efficiency_permille: 940 + (i % 10) * 5,
                purification_gain_permille: 550 + (i % 12) * 25,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hatp_lifecycle(
                profile_id, &channels, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, HATP_TELEPORTATION_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_teleportation_channels_count, 20);
        assert_eq!(desc.mean_feedforward_classical_delay_ns, exp_delay);
        assert_eq!(desc.mean_teleportation_throughput_kpps, exp_throughput);
        assert!(desc.execution_latency_ns <= MAX_HATP_LATENCY_NS);

        assert_eq!(wire.len(), HATP_TELEPORTATION_WIRE_LEN);
        let decoded = HatpDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_hatp_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HatpCvTeleportationPurificationEngine::new(0).with_auth_key(auth_key);

    let channels: Vec<_> = (1..=16).map(make_test_hatp_channel).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| HatpTeleportationTelemetryEntry {
            channel_id: i,
            teleported_fidelity_permille: 975,
            homodyne_efficiency_permille: 960,
            purification_gain_permille: 650,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_hatp_lifecycle(
            PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
            &channels,
            &telemetry,
            &tx_master,
            &rx_target,
            1,
        )
        .expect("Lifecycle failed");

    // 16 critical tamper offsets across header, metrics, digests, and MAC
    let tamper_offsets = [0, 3, 4, 5, 6, 7, 8, 12, 16, 20, 40, 48, 80, 112, 144, 208];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = HatpDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_hatp_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = HatpCvTeleportationPurificationEngine::new(5).with_auth_key(auth_key);

    let channels: Vec<_> = (1..=8).map(make_test_hatp_channel).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| HatpTeleportationTelemetryEntry {
            channel_id: i,
            teleported_fidelity_permille: 970,
            homodyne_efficiency_permille: 955,
            purification_gain_permille: 620,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 5 when current is 5)
    let res = engine.execute_full_hatp_lifecycle(
        PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
        &channels,
        &telemetry,
        &tx_master,
        &rx_target,
        5,
    );
    assert_eq!(
        res.unwrap_err(),
        HatpCvTeleportationPurificationError::NonMonotonicEpoch {
            current: 5,
            next: 5,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = HatpCvTeleportationPurificationEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_hatp_lifecycle(
        PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
        &channels,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        HatpCvTeleportationPurificationError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = HatpCvTeleportationPurificationEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_hatp_lifecycle(
        PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        HatpCvTeleportationPurificationError::EmptyCalibrationEntries
    );
}
