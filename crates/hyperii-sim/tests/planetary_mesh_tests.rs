#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-sim` Planetary-Scale Autonomous Agent Mesh Simulation (Stage 50 / ADR-336)

use hyperii_sim::{
    geodesic_distance_km, speed_of_light_floor_us, PlanetaryError, PlanetaryMeshAttestation,
    PlanetaryMeshEngine, RegionId,
};

#[test]
fn integration_stage50_twin_deterministic_planetary_simulation() {
    let auth_key = [0x77u8; 32];
    let seed = 987654321u64;
    let agents = 5_000u32;
    let steps = 500u32;

    let mut engine1 = PlanetaryMeshEngine::new(agents, 50_000, 0.03, seed).unwrap();
    let mut engine2 = PlanetaryMeshEngine::new(agents, 50_000, 0.03, seed).unwrap();

    let desc1 = engine1.run_simulation(steps, &auth_key).unwrap();
    let desc2 = engine2.run_simulation(steps, &auth_key).unwrap();

    // Twin deterministic reproducibility: Bit-for-bit identical Merkle root and MAC
    assert_eq!(
        desc1.global_state_merkle_root,
        desc2.global_state_merkle_root
    );
    assert_eq!(desc1.attestation_auth_mac, desc2.attestation_auth_mac);
    assert_eq!(desc1.to_wire_bytes(), desc2.to_wire_bytes());

    // Invariant counters must match identically
    assert_eq!(
        desc1.total_micropayments_settled,
        desc2.total_micropayments_settled
    );
    assert_eq!(desc1.total_disputes_resolved, desc2.total_disputes_resolved);
    assert_eq!(
        desc1.total_zombie_fences_blocked,
        desc2.total_zombie_fences_blocked
    );
    assert_eq!(desc1.total_byzantine_evicted, desc2.total_byzantine_evicted);
    assert_eq!(desc1.total_partitions_healed, desc2.total_partitions_healed);
    assert!(desc1.all_invariants_held);
    assert!(desc1.verify_mac(&auth_key));
}

#[test]
fn integration_stage50_global_financial_conservation_and_fencing_invariants() {
    let auth_key = [0xABu8; 32];
    let seed = 42u64;
    let agents = 2_500u32;
    let steps = 800u32;

    let mut engine = PlanetaryMeshEngine::new(agents, 100_000, 0.05, seed).unwrap();
    let initial_capital = engine.invariants.initial_total_capital_subcents;
    assert_eq!(initial_capital, (agents as u64) * 100_000);

    let desc = engine.run_simulation(steps, &auth_key).unwrap();

    // Invariant 1: Financial Conservation Invariant
    assert!(
        engine
            .invariants
            .audit_financial_conservation(&engine.agents),
        "Total planetary capital must be strictly conserved"
    );
    assert_eq!(desc.total_capital_conserved_subcents, initial_capital);

    // Invariant 2: Zombie Fences Blocked (FLIP Monotonicity ADR-310)
    assert!(
        desc.total_zombie_fences_blocked > 0,
        "Stale zombie writes must be generated and rejected"
    );

    // Invariant 3: Autonomous Byzantine Eviction
    assert!(
        desc.total_byzantine_evicted > 0,
        "Byzantine adversaries must be identified and evicted"
    );

    // Verify all evicted nodes have advanced lease fence epochs
    for agent in &engine.agents {
        if agent.is_evicted {
            assert!(
                agent.current_fence_epoch > 1,
                "Evicted agents must have advanced lease fence epochs"
            );
        }
    }
}

#[test]
fn integration_stage50_192_byte_wire_codec_and_tamper_rejection() {
    let auth_key = [0x55u8; 32];
    let attestation = PlanetaryMeshAttestation {
        seed: 1337,
        total_agents: 100_000,
        total_steps: 10_000,
        total_capital_conserved_subcents: 5_000_000_000,
        total_micropayments_settled: 4_500,
        total_disputes_resolved: 1_200,
        total_zombie_fences_blocked: 850,
        total_sol_violations_blocked: 120,
        total_byzantine_evicted: 95,
        total_partitions_healed: 30,
        active_regions_mask: 0x3F,
        all_invariants_held: true,
        simulated_time_ms: 120,
        global_state_merkle_root: [0x42u8; 32],
        attestation_auth_mac: [0u8; 32],
    };

    let mut signed = attestation.clone();
    signed.attestation_auth_mac = signed.compute_mac(&auth_key);
    assert!(signed.verify_mac(&auth_key));

    let wire = signed.to_wire_bytes();
    assert_eq!(wire.len(), PlanetaryMeshAttestation::WIRE_LEN);
    assert_eq!(wire.len(), 192);

    let decoded = PlanetaryMeshAttestation::from_wire_bytes(&wire).expect("decoding succeeds");
    assert_eq!(decoded.seed, 1337);
    assert_eq!(decoded.total_agents, 100_000);
    assert_eq!(decoded.global_state_merkle_root, [0x42u8; 32]);
    assert!(decoded.verify_mac(&auth_key));

    // Tamper magic bytes [0..4]
    for b in 0..4 {
        let mut corrupt = wire;
        corrupt[b] ^= 0xEE;
        assert_eq!(
            PlanetaryMeshAttestation::from_wire_bytes(&corrupt),
            Err(PlanetaryError::InvalidMagic)
        );
    }

    // Tamper reserved padding 1 [86..88]
    for b in 86..88 {
        let mut corrupt = wire;
        corrupt[b] = 0x01;
        assert_eq!(
            PlanetaryMeshAttestation::from_wire_bytes(&corrupt),
            Err(PlanetaryError::ReservedPaddingNonZero)
        );
    }

    // Tamper reserved padding 2 [96..128]
    for b in 96..128 {
        let mut corrupt = wire;
        corrupt[b] = 0xFF;
        assert_eq!(
            PlanetaryMeshAttestation::from_wire_bytes(&corrupt),
            Err(PlanetaryError::ReservedPaddingNonZero)
        );
    }

    // Truncated wire buffer (< 192 bytes)
    assert_eq!(
        PlanetaryMeshAttestation::from_wire_bytes(&wire[..100]),
        Err(PlanetaryError::InvalidWireLength {
            expected: 192,
            received: 100
        })
    );

    // Tamper MAC bytes [160..192]
    for b in 160..192 {
        let mut corrupt = wire;
        corrupt[b] ^= 0xAA;
        let parsed = PlanetaryMeshAttestation::from_wire_bytes(&corrupt).unwrap();
        assert!(!parsed.verify_mac(&auth_key));
    }
}

#[test]
fn integration_stage50_transoceanic_partition_resilience_and_monotonic_healing() {
    let auth_key = [0x99u8; 32];
    let seed = 2026u64;
    let mut engine = PlanetaryMeshEngine::new(1_000, 20_000, 0.02, seed).unwrap();

    // Verify optical floors
    assert_eq!(
        geodesic_distance_km(RegionId::UsEast, RegionId::EuCentral),
        6_200
    );
    assert_eq!(
        speed_of_light_floor_us(RegionId::UsEast, RegionId::EuCentral),
        62_000
    );
    assert_eq!(
        geodesic_distance_km(RegionId::UsWest, RegionId::ApEast),
        8_800
    );
    assert_eq!(
        speed_of_light_floor_us(RegionId::UsWest, RegionId::ApEast),
        88_000
    );

    let desc = engine.run_simulation(400, &auth_key).unwrap();

    // Partitions must be injected and healed
    assert!(desc.total_partitions_healed > 0);
    assert!(desc.all_invariants_held);
    assert!(engine
        .invariants
        .audit_financial_conservation(&engine.agents));
}
