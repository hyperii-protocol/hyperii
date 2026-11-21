#![forbid(unsafe_code)]
//! Integration Tests for Stage 252: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Capacity Quantum State Entanglement Swapping & Anyonic Teleportation Mesh Fabric (`HAAT`)
//!
//! Normative References:
//! - ADR-001/004/005/011/302/304/309/397/483
//! - Conformance: CONF-234 (IETF draft-hyperii-core-protocol-03)

use hyperii_hnx::space_ground_cv_anyonic_teleportation_fabric::{
    make_test_haat_channel, HaatCvAnyonicTeleportationEngine, HaatCvAnyonicTeleportationError,
    HaatDescriptor, HaatTeleportationTelemetryEntry, HAAT_ANYONIC_TELEPORTATION_MAGIC,
    HAAT_ANYONIC_TELEPORTATION_WIRE_LEN, MAX_HAAT_LATENCY_NS,
    PROFILE_ATMOSPHERIC_TURBULENCE_IMMUNE_ANYONIC_COHERENCE_GATEWAY,
    PROFILE_INTER_CONSTELLATION_ANYONIC_SWAPPING_MESH_FABRIC,
    PROFILE_SPACE_GROUND_ANYONIC_STATE_TELEPORTATION_RELAY,
    PROFILE_ZERO_TRUST_NON_LOCAL_TOPOLOGICAL_CLOUD_FABRIC,
};

#[test]
fn test_haat_all_operational_profiles_lifecycle() {
    let profiles = [
        (
            PROFILE_SPACE_GROUND_ANYONIC_STATE_TELEPORTATION_RELAY,
            220,
            1500,
        ),
        (
            PROFILE_INTER_CONSTELLATION_ANYONIC_SWAPPING_MESH_FABRIC,
            95,
            4200,
        ),
        (
            PROFILE_ATMOSPHERIC_TURBULENCE_IMMUNE_ANYONIC_COHERENCE_GATEWAY,
            380,
            920,
        ),
        (
            PROFILE_ZERO_TRUST_NON_LOCAL_TOPOLOGICAL_CLOUD_FABRIC,
            140,
            6000,
        ),
    ];

    let auth_key = [0x5Au8; 32];
    let tx_master = [0x11u8; 32];
    let rx_target = [0x22u8; 32];

    for (p_idx, &(profile_id, exp_delay, exp_throughput)) in profiles.iter().enumerate() {
        let epoch = (p_idx as u32) + 1;
        let mut engine = HaatCvAnyonicTeleportationEngine::new(epoch - 1).with_auth_key(auth_key);

        let channels: Vec<_> = (1..=20).map(make_test_haat_channel).collect();
        let telemetry: Vec<_> = (1..=20)
            .map(|i| HaatTeleportationTelemetryEntry {
                channel_id: i,
                teleported_anyonic_fidelity_permille: 960 + (i % 8) * 4,
                braiding_preservation_permille: 940 + (i % 10) * 5,
                swapping_gain_permille: 550 + (i % 12) * 25,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_haat_lifecycle(
                profile_id, &channels, &telemetry, &tx_master, &rx_target, epoch,
            )
            .expect("Lifecycle failure");

        assert_eq!(desc.magic, HAAT_ANYONIC_TELEPORTATION_MAGIC);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.profile_id, profile_id);
        assert_eq!(desc.evaluated_anyonic_channels_count, 20);
        assert_eq!(desc.mean_quantum_memory_feedforward_ns, exp_delay);
        assert_eq!(desc.mean_anyonic_routing_throughput_kpps, exp_throughput);
        assert!(desc.execution_latency_ns <= MAX_HAAT_LATENCY_NS);

        assert_eq!(wire.len(), HAAT_ANYONIC_TELEPORTATION_WIRE_LEN);
        let decoded = HaatDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire roundtrip failed");
        assert_eq!(decoded, desc);
    }
}

#[test]
fn test_haat_16_point_tamper_rejection_matrix() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x33u8; 32];
    let rx_target = [0x44u8; 32];
    let mut engine = HaatCvAnyonicTeleportationEngine::new(0).with_auth_key(auth_key);

    let channels: Vec<_> = (1..=16).map(make_test_haat_channel).collect();
    let telemetry: Vec<_> = (1..=16)
        .map(|i| HaatTeleportationTelemetryEntry {
            channel_id: i,
            teleported_anyonic_fidelity_permille: 975,
            braiding_preservation_permille: 960,
            swapping_gain_permille: 650,
        })
        .collect();

    let (_desc, wire) = engine
        .execute_full_haat_lifecycle(
            PROFILE_SPACE_GROUND_ANYONIC_STATE_TELEPORTATION_RELAY,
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
        let res = HaatDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {} should have been rejected!",
            offset
        );
    }
}

#[test]
fn test_haat_boundary_edge_cases_and_non_monotonic_epoch() {
    let auth_key = [0x5Au8; 32];
    let tx_master = [0x55u8; 32];
    let rx_target = [0x66u8; 32];
    let mut engine = HaatCvAnyonicTeleportationEngine::new(5).with_auth_key(auth_key);

    let channels: Vec<_> = (1..=8).map(make_test_haat_channel).collect();
    let telemetry: Vec<_> = (1..=8)
        .map(|i| HaatTeleportationTelemetryEntry {
            channel_id: i,
            teleported_anyonic_fidelity_permille: 970,
            braiding_preservation_permille: 955,
            swapping_gain_permille: 620,
        })
        .collect();

    // 1. Non-monotonic epoch (attempting 5 when current is 5)
    let res = engine.execute_full_haat_lifecycle(
        PROFILE_SPACE_GROUND_ANYONIC_STATE_TELEPORTATION_RELAY,
        &channels,
        &telemetry,
        &tx_master,
        &rx_target,
        5,
    );
    assert_eq!(
        res.unwrap_err(),
        HaatCvAnyonicTeleportationError::NonMonotonicEpoch {
            current: 5,
            next: 5,
        }
    );

    // 2. Endpoint collision (tx == rx)
    let mut engine2 = HaatCvAnyonicTeleportationEngine::new(0).with_auth_key(auth_key);
    let res2 = engine2.execute_full_haat_lifecycle(
        PROFILE_SPACE_GROUND_ANYONIC_STATE_TELEPORTATION_RELAY,
        &channels,
        &telemetry,
        &tx_master,
        &tx_master,
        1,
    );
    assert_eq!(
        res2.unwrap_err(),
        HaatCvAnyonicTeleportationError::EndpointIdentityCollision
    );

    // 3. Empty calibration entries
    let mut engine3 = HaatCvAnyonicTeleportationEngine::new(0).with_auth_key(auth_key);
    let res3 = engine3.execute_full_haat_lifecycle(
        PROFILE_SPACE_GROUND_ANYONIC_STATE_TELEPORTATION_RELAY,
        &[],
        &telemetry,
        &tx_master,
        &rx_target,
        1,
    );
    assert_eq!(
        res3.unwrap_err(),
        HaatCvAnyonicTeleportationError::EmptyCalibrationEntries
    );
}
