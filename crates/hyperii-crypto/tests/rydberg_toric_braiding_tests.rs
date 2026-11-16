#![forbid(unsafe_code)]
//! # Stage 219 Integration Tests: Quantum Many-Body Rydberg Atom Array Quantum Simulator & Toric Code Anyonic Topological Braiding Engine

use hyperii_crypto::rydberg_toric_braiding::{
    make_test_rbtc_node, RbtcBraidingTelemetryEntry, RbtcRydbergToricDescriptor,
    RbtcRydbergToricEngine, RbtcRydbergToricError, RbtcTweezerGeometryEntry, FLAG_ALL_RBTC_STAGES,
    MAX_RBTC_LATENCY_NS, PROFILE_NON_ABELIAN_FIBONACCI_BRAIDING,
    PROFILE_RYDBERG_BLOCKADE_SIMULATION, PROFILE_TOPOLOGICAL_SURFACE_CODE_LATTICE,
    PROFILE_TORIC_CODE_ANYONIC_BRAIDING, RBTC_RYDBERG_TORIC_MAGIC, RBTC_RYDBERG_TORIC_VERSION,
    RBTC_RYDBERG_TORIC_WIRE_LEN,
};

fn generate_test_geometries(count: usize) -> Vec<RbtcTweezerGeometryEntry> {
    (0..count)
        .map(|i| RbtcTweezerGeometryEntry {
            atom_id: i as u32,
            position_x_nm: 10_000 + ((i % 20) as u32) * 500,
            position_y_nm: 20_000 + ((i % 15) as u32) * 400,
            detuning_khz: 100 + ((i % 10) as u32) * 10,
        })
        .collect()
}

fn generate_test_telemetry(count: usize) -> Vec<RbtcBraidingTelemetryEntry> {
    (0..count)
        .map(|i| RbtcBraidingTelemetryEntry {
            anyon_id: i as u32,
            stabilizer_fidelity_permille: 990 + ((i % 10) as u32),
            braiding_phase_error_ppb: 200 + ((i % 20) as u32) * 10,
            state_purity_permille: 980 + ((i % 15) as u32),
        })
        .collect()
}

#[test]
fn integration_stage219_rbtc_rydberg_toric_lifecycle() {
    let auth_key = [0x5Au8; 32];
    let profiles = [
        PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
        PROFILE_RYDBERG_BLOCKADE_SIMULATION,
        PROFILE_NON_ABELIAN_FIBONACCI_BRAIDING,
        PROFILE_TOPOLOGICAL_SURFACE_CODE_LATTICE,
    ];

    let mut current_epoch = 100;
    let mut engine = RbtcRydbergToricEngine::new(current_epoch).with_auth_key(auth_key);

    for (step_idx, &profile) in profiles.iter().enumerate() {
        let node_a = make_test_rbtc_node((0x20 + step_idx) as u8);
        let node_b = make_test_rbtc_node((0x90 + step_idx) as u8);
        current_epoch += 10;

        let geometries = generate_test_geometries(32);
        let telemetry = generate_test_telemetry(32);

        let (desc, wire) = engine
            .execute_full_rbtc_lifecycle(
                profile,
                &geometries,
                &telemetry,
                current_epoch,
                &node_a,
                &node_b,
            )
            .expect("RBTC full lifecycle execution must succeed");

        assert_eq!(wire.len(), RBTC_RYDBERG_TORIC_WIRE_LEN);
        assert_eq!(&wire[0..4], &RBTC_RYDBERG_TORIC_MAGIC);
        assert_eq!(wire[4], RBTC_RYDBERG_TORIC_VERSION);
        assert_eq!(wire[5], FLAG_ALL_RBTC_STAGES);

        assert_eq!(desc.epoch, current_epoch);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.evaluated_rydberg_atom_count, 32);
        assert_eq!(desc.tx_master_hgei, node_a);
        assert_eq!(desc.rx_target_hgei, node_b);
        assert!(desc.execution_latency_ns <= MAX_RBTC_LATENCY_NS);

        let decoded = RbtcRydbergToricDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire roundtrip decoding must succeed");
        assert_eq!(desc, decoded);
    }
}

#[test]
fn integration_stage219_rbtc_rydberg_toric_16_point_tamper_matrix() {
    let auth_key = [0x5Au8; 32];
    let mut engine = RbtcRydbergToricEngine::new(10).with_auth_key(auth_key);
    let geometries = generate_test_geometries(16);
    let telemetry = generate_test_telemetry(16);
    let node_a = make_test_rbtc_node(0x41);
    let node_b = make_test_rbtc_node(0x42);

    let (_desc, wire) = engine
        .execute_full_rbtc_lifecycle(
            PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
            &geometries,
            &telemetry,
            20,
            &node_a,
            &node_b,
        )
        .expect("Lifecycle execution must succeed");

    let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0xA5;

        let res = RbtcRydbergToricDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger cryptographic or semantic failure"
        );
    }

    // Auth key mismatch check
    let wrong_key = [0x99u8; 32];
    let res = RbtcRydbergToricDescriptor::from_wire_bytes(&wire, &wrong_key);
    assert!(
        res.is_err(),
        "Mismatched authentication key must fail MAC verification"
    );
}

#[test]
fn integration_stage219_rbtc_rydberg_toric_edge_cases_and_conformance() {
    let auth_key = [0x5Au8; 32];
    let mut engine = RbtcRydbergToricEngine::new(50).with_auth_key(auth_key);
    let node_a = make_test_rbtc_node(0x55);
    let node_b = make_test_rbtc_node(0x66);

    let geometries = generate_test_geometries(8);
    let telemetry = generate_test_telemetry(8);

    // Endpoint collision rejection
    let collision_err = engine
        .execute_full_rbtc_lifecycle(
            PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
            &geometries,
            &telemetry,
            51,
            &node_a,
            &node_a,
        )
        .unwrap_err();
    assert_eq!(
        collision_err,
        RbtcRydbergToricError::EndpointIdentityCollision
    );

    // Monotonic epoch progression rejection
    let mut engine2 = RbtcRydbergToricEngine::new(50).with_auth_key(auth_key);
    let stale_epoch_err = engine2
        .execute_full_rbtc_lifecycle(
            PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
            &geometries,
            &telemetry,
            50, // Not greater than 50
            &node_a,
            &node_b,
        )
        .unwrap_err();
    assert_eq!(
        stale_epoch_err,
        RbtcRydbergToricError::NonMonotonicEpoch {
            current_epoch: 50,
            offered_epoch: 50,
        }
    );
}
