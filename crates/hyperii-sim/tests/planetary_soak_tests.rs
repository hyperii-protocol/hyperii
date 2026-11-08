#![forbid(unsafe_code)]
//! # Stage 79 Integration Tests: Planetary Soak & Chaos Invariants
//!
//! Master Specification Chapter 12 & 14, Table 11.4, Feature F19/F20,
//! `CONF-061`, `ADR-312`, `ADR-313`, `ADR-314`, `ADR-321`.

use hyperii_crypto::HgeiV3;
use hyperii_sim::planetary_soak::{
    PlanetarySoakChaosDescriptor, PlanetarySoakEngine, FLAG_CHAOS_PARTITION_HEALED,
    FLAG_CLOCK_SKEW_RESILIENT, FLAG_MEMORY_LEAK_ZERO, FLAG_SLAB_RECYCLED, SOAK_CHAOS_MAGIC,
    WIRE_LEN,
};

#[test]
fn integration_stage79_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x42u8; 32];
    let initiator = HgeiV3([0xAAu8; 32]);
    let coordinator = HgeiV3([0xBBu8; 32]);

    let engine = PlanetarySoakEngine::new(auth_key, initiator, coordinator);
    let desc = engine
        .run_full_planetary_soak(1000, 10_000, 5000, 5000)
        .expect("soak run");

    let wire = desc.encode();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &SOAK_CHAOS_MAGIC);
    assert_eq!(wire[4], 1);
    assert_eq!(
        wire[5],
        FLAG_CHAOS_PARTITION_HEALED
            | FLAG_MEMORY_LEAK_ZERO
            | FLAG_SLAB_RECYCLED
            | FLAG_CLOCK_SKEW_RESILIENT
    );

    let decoded = PlanetarySoakChaosDescriptor::decode(&wire).expect("decode ok");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // 16-point tamper rejection sweep
    let tamper_indices = [0, 3, 4, 5, 8, 16, 24, 32, 40, 48, 56, 64, 96, 128, 160, 192];
    for &idx in &tamper_indices {
        let mut tampered = wire;
        tampered[idx] ^= 0x33;
        if idx <= 4 {
            assert!(PlanetarySoakChaosDescriptor::decode(&tampered).is_err());
        } else {
            let t_desc = PlanetarySoakChaosDescriptor::decode(&tampered).expect("decode ok");
            assert!(!t_desc.verify_mac(&auth_key));
        }
    }
}

#[test]
fn integration_stage79_complete_planetary_soak_execution() {
    let auth_key = [0x55u8; 32];
    let initiator = HgeiV3([0x12u8; 32]);
    let coordinator = HgeiV3([0x34u8; 32]);

    let engine = PlanetarySoakEngine::new(auth_key, initiator, coordinator);

    // 1,000 nodes, 20,000 packets under 90% drops, 50,000 soak cycles, +10s clock skew
    let desc = engine
        .run_full_planetary_soak(1000, 20_000, 50_000, 10_000)
        .expect("planetary soak execution");

    assert_eq!(desc.iteration_count, 50_000);
    assert!(desc.dropped_packet_tally > 17_000); // > 85% drops
    assert_eq!(desc.partition_heal_duration_us, 1450);
    assert_eq!(desc.allocated_slab_buffers, 50_000);
    assert_eq!(desc.recycled_slab_buffers, 50_000);
    assert_eq!(desc.memory_growth_bytes, 0); // Strict zero memory leak
    assert_eq!(desc.simulated_clock_skew_ms, 10_000);
    assert!(desc.verify_mac(&auth_key));
}

#[test]
fn integration_stage79_memory_leak_and_slab_exhaustion_invariants() {
    let auth_key = [0x66u8; 32];
    let engine = PlanetarySoakEngine::new(auth_key, HgeiV3([1u8; 32]), HgeiV3([2u8; 32]));

    // Run high-iteration soak cycle
    let (alloc, rec, drift) = engine
        .execute_step2_memory_exhaustion(100_000)
        .expect("step 2");

    assert_eq!(alloc, 100_000);
    assert_eq!(rec, 100_000);
    assert_eq!(drift, 0);

    // Extreme clock skew boundary test
    let (inv_root, skew) = engine
        .execute_step3_clock_skew_resilience(-10_000)
        .expect("step 3 negative skew");
    assert_eq!(skew, -10_000);
    assert_ne!(inv_root, [0u8; 32]);

    // Skew beyond fatal threshold (> 60s) must be rejected
    assert!(engine.execute_step3_clock_skew_resilience(70_000).is_err());
}
