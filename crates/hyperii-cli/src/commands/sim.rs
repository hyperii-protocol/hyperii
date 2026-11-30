//! Seeded Deterministic Chaos Simulation, Fuzzing & Formal Verification CLI Commands.

use crate::cli::print_banner;
use hyperii_crypto::HgeiV3;
use hyperii_sim::adversarial_audit::{
    AdversarialThreatEngine, ALL_ADVERSARIES_MASK, ALL_STRIDE_CATEGORIES_MASK,
};
use hyperii_sim::formal_proof::{
    FormalProofAttestationDescriptor, FormalProofEngine, ProtocolEvent, TlaTraceGenerator,
    ALL_INVARIANTS_MASK,
};
use hyperii_sim::planetary_soak::{PlanetarySoakChaosDescriptor, PlanetarySoakEngine};
use hyperii_sim::production_release::{
    ProductionReleaseDescriptor, ProductionReleaseEngine, CANONICAL_RELEASE_TAG,
};
use hyperii_sim::symbolic::SymbolicModelChecker;
use hyperii_sim::{
    run_deterministic_simulation, run_deterministic_simulation_with_trace,
    run_in_process_fuzz_campaign, verify_simulation_trace_against_tlaplus,
};

pub fn cmd_sim(args: &[String]) {
    print_banner();
    let seed = args
        .get(2)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(42);
    let iters = args
        .get(3)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(1000);
    let rep = run_deterministic_simulation(seed, iters);
    println!(
        "Deterministic Chaos Simulation Complete (seed = {}):",
        rep.seed
    );
    println!(
        "  • Total Packets Simulated       : {}",
        rep.total_packets_simulated
    );
    println!(
        "  • Forged MAHE Chunks Blocked    : {}",
        rep.forged_mahe_chunks_blocked
    );
    println!(
        "  • VM Rollbacks Healed (ADR-303) : {}",
        rep.vm_rollbacks_healed
    );
    println!(
        "  • Zombie Fences Rejected (FLIP) : {}",
        rep.zombie_fences_rejected
    );
    println!(
        "  • Mesh Greedy Voids Recovered   : {}",
        rep.mesh_greedy_voids_recovered
    );
    println!(
        "  • All Safety Invariants Held    : {}",
        rep.all_invariants_held
    );
}

pub fn cmd_fuzz(args: &[String]) {
    print_banner();
    let seed = args
        .get(2)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2026);
    let iters = args
        .get(3)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(5000);
    let rep = run_in_process_fuzz_campaign(seed, iters);
    println!(
        "In-Process Deterministic Fuzz Campaign Complete (seed = {}):",
        rep.seed
    );
    println!(
        "  • Total Fuzz Inputs Tested      : {}",
        rep.total_fuzz_inputs
    );
    println!(
        "  • HES Zero-Copy & Arena Checked : {}",
        rep.hes_zero_copy_checked
    );
    println!(
        "  • HNX 16B & AEAD Packets Checked: {}",
        rep.hnx_aead_headers_checked
    );
    println!(
        "  • MAHE Bao Merkle Chunks Checked: {}",
        rep.mahe_merkle_chunks_checked
    );
    println!(
        "  • HCS & BADP DAGs Checked       : {}",
        rep.hcs_and_badp_checked
    );
    println!(
        "  • Panics or Memory Violations   : {}",
        rep.panics_or_violations
    );
}

pub fn cmd_formal() {
    print_banner();
    println!("Executing CI-Bound TLA+ Trace Equivalence & Formal State-Machine Proof...");
    let (_, trace) = run_deterministic_simulation_with_trace(42, 250);
    let att = verify_simulation_trace_against_tlaplus(&trace).expect("TLA+ trace verification ok");
    assert!(att.all_invariants_held);

    let auth_key = [0x64u8; 32];
    let verifier = HgeiV3([0x65; 32]);
    let agent = HgeiV3([0x66; 32]);
    let events = vec![
        ProtocolEvent::CpcpCreditAllocated {
            pool_id: 0,
            amount: 100,
        },
        ProtocolEvent::FlipLeaseAcquired {
            epoch: 1,
            lease_holder: agent,
            fencing_token: 42,
        },
        ProtocolEvent::StateMutationCommitted {
            epoch: 1,
            fencing_token: 42,
            state_hash: [0xEF; 32],
        },
        ProtocolEvent::FlipLeaseExpired {
            epoch: 1,
            fencing_token: 42,
        },
    ];
    let tla_spec = TlaTraceGenerator::generate_tla_spec("HyperII_Formal_Trace", &events);
    assert!(tla_spec.contains("MODULE HyperII_Formal_Trace"));
    let desc = FormalProofEngine::verify_state_invariants(
        500, &events, verifier, [0x77; 32], [0x88; 16], &auth_key,
    )
    .expect("Formal proof engine verification ok");
    assert_eq!(desc.invariant_flags, ALL_INVARIANTS_MASK);
    let wire = desc.to_bytes();
    let decoded = FormalProofAttestationDescriptor::from_bytes(&wire, &auth_key)
        .expect("Formal proof wire decode ok");
    assert_eq!(decoded.invariant_flags, ALL_INVARIANTS_MASK);
    println!(
        "  • TLA+ Events Checked : {} transitions (5/5 safety invariants held) -> PASS",
        att.total_events_checked
    );
}

pub fn cmd_kani() {
    print_banner();
    println!("Executing Formal Kani Symbolic Bounded Model-Checking Harnesses (ADR-328)...");
    let rep = SymbolicModelChecker::verify_all_invariants(42);
    assert!(rep.all_invariants_held);
    println!(
        "  • Batch Variations Checked  : {}",
        rep.batch_variations_checked
    );
    println!(
        "  • Field Identities Verified : {}",
        rep.field_identities_verified
    );
    println!("  • Symbolic Proof Status     : PASS (All invariants held)");
}

pub fn cmd_soak() {
    print_banner();
    println!("Executing Planetary Chaos & Zero-Leak Slab Soak Verification (ADR-312..314)...");
    let auth_key = [0x79u8; 32];
    let engine = PlanetarySoakEngine::new(auth_key, HgeiV3([0x11; 32]), HgeiV3([0x22; 32]));
    let desc = engine
        .run_full_planetary_soak(1000, 10_000, 10_000, 5000)
        .expect("Soak test ok");
    let wire = desc.encode();
    let decoded = PlanetarySoakChaosDescriptor::decode(&wire).expect("Decode ok");
    assert!(decoded.verify_mac(&auth_key));
    assert_eq!(decoded.memory_growth_bytes, 0);
    println!(
        "  • Slab Allocations Recycled : {} (Memory growth = {} B) -> PASS",
        decoded.recycled_slab_buffers, decoded.memory_growth_bytes
    );
}

pub fn cmd_release() {
    print_banner();
    println!("Executing Production Release & SLSA Level 3 Consolidation Check...");
    let auth_key = [0x80u8; 32];
    let engine = ProductionReleaseEngine::new(auth_key, HgeiV3([0x33; 32]));
    let desc = engine
        .run_full_production_release(57, 367, [0xAB; 32], 1_777_000_000_000_000_000)
        .expect("Release check ok");
    let wire = desc.encode();
    let decoded = ProductionReleaseDescriptor::decode(&wire).expect("Decode ok");
    assert!(decoded.verify_mac(&auth_key));
    assert_eq!(&decoded.release_tag_ascii, CANONICAL_RELEASE_TAG);
    println!("  • Canonical Release Tag     : v3.0.0-FINAL -> PASS");
}

pub fn cmd_security_audit() {
    print_banner();
    println!("Executing Autonomous STRIDE & Adversarial Penetration Audit (A1..A8)...");
    let auth_key = [0x82u8; 32];
    let engine = AdversarialThreatEngine::new(auth_key, HgeiV3([0xAA; 32]), HgeiV3([0xBB; 32]));
    let desc = engine
        .run_full_adversarial_security_audit(
            ALL_ADVERSARIES_MASK,
            ALL_STRIDE_CATEGORIES_MASK,
            1_000,
            [0x77; 16],
        )
        .expect("Adversarial audit ok");
    assert_eq!(desc.tested_adversary_bitmask, ALL_ADVERSARIES_MASK);
    assert_eq!(
        desc.stride_categories_covered,
        ALL_STRIDE_CATEGORIES_MASK.count_ones()
    );
    assert_eq!(desc.attacks_mitigated_count, desc.attacks_launched_count);
    println!(
        "  • Attacks Launched / Mitigated : {} / {} (0 unmitigated) -> PASS",
        desc.attacks_launched_count, desc.attacks_mitigated_count
    );
}
