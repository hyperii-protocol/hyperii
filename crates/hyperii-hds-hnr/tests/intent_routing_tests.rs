#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::intent_routing::{
    CandidateRelayBid, IntentRoutingDescriptor, IntentRoutingEngine, IntentRoutingError,
    IntentRoutingPolicy, FLAG_INTENT_DECOMPOSED, FLAG_ROUTE_ACTIVE, FLAG_SLA_LEASE_LATCHED,
    FLAG_VCG_AUCTION_SETTLED, INTENT_ROUTING_MAGIC, INTENT_ROUTING_WIRE_LEN,
    JURISDICTION_APAC_STRICT, JURISDICTION_EU_GDPR, JURISDICTION_GLOBAL_NEUTRAL,
};

#[test]
fn integration_stage86_wire_descriptor_and_16_point_tamper_matrix() {
    let auth_key = [0x64u8; 32];
    let origin = HgeiV3([0x21u8; 32]);
    let dest = HgeiV3([0x43u8; 32]);
    let engine = IntentRoutingEngine::new(auth_key, origin, dest);

    let policy = IntentRoutingPolicy {
        max_latency_us: 20_000,
        max_price_nanocents: 80_000,
        required_jurisdiction_mask: JURISDICTION_EU_GDPR,
        min_carbon_efficiency_bps: 850,
    };

    let bids = vec![
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xD1; 32]),
            bid_price_nanocents: 30_000,
            reported_latency_us: 12_000,
            jurisdiction_mask: JURISDICTION_EU_GDPR,
            carbon_efficiency_bps: 920,
        },
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xD2; 32]),
            bid_price_nanocents: 45_000,
            reported_latency_us: 14_000,
            jurisdiction_mask: JURISDICTION_EU_GDPR,
            carbon_efficiency_bps: 900,
        },
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xD3; 32]),
            bid_price_nanocents: 60_000,
            reported_latency_us: 16_000,
            jurisdiction_mask: JURISDICTION_EU_GDPR,
            carbon_efficiency_bps: 880,
        },
    ];

    let desc = engine
        .run_full_intent_routing(&policy, &bids, 1_720_000_555_000_000_000)
        .expect("intent routing");

    let wire = desc.encode();
    assert_eq!(wire.len(), INTENT_ROUTING_WIRE_LEN);
    assert_eq!(&wire[0..4], &INTENT_ROUTING_MAGIC);
    assert_eq!(desc.magic, INTENT_ROUTING_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(
        desc.stage_flags,
        FLAG_INTENT_DECOMPOSED
            | FLAG_VCG_AUCTION_SETTLED
            | FLAG_SLA_LEASE_LATCHED
            | FLAG_ROUTE_ACTIVE
    );
    assert_eq!(desc.candidate_relay_bids, 3);
    assert_eq!(desc.selected_path_hop_count, 3);
    assert_eq!(desc.settled_vcg_clearing_price_nanocents, 45_000); // Second price
    assert_eq!(desc.origin_agent_hgei, origin);
    assert_eq!(desc.destination_service_hgei, dest);

    assert!(desc.verify_mac(&auth_key));
    let decoded = IntentRoutingDescriptor::decode(&wire).expect("decode");
    assert_eq!(decoded, desc);

    // 16-point tamper rejection sweep
    let tamper_points = [0, 1, 4, 5, 6, 8, 10, 12, 16, 24, 32, 64, 96, 128, 160, 191];
    for &pt in &tamper_points {
        let mut tampered = wire;
        tampered[pt] ^= 0x01;
        if let Ok(t_desc) = IntentRoutingDescriptor::decode(&tampered) {
            assert!(
                !t_desc.verify_mac(&auth_key),
                "Tampered byte at index {pt} must fail MAC verification"
            );
        }
    }
}

#[test]
fn integration_stage86_intent_decomposition_and_vcg_clearing() {
    let auth_key = [0x65u8; 32];
    let origin = HgeiV3([0x22u8; 32]);
    let dest = HgeiV3([0x44u8; 32]);
    let engine = IntentRoutingEngine::new(auth_key, origin, dest);

    let policy = IntentRoutingPolicy {
        max_latency_us: 15_000,
        max_price_nanocents: 50_000,
        required_jurisdiction_mask: JURISDICTION_APAC_STRICT,
        min_carbon_efficiency_bps: 800,
    };

    let bids = vec![
        // Filtered out: latency too high (18ms > 15ms)
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xE1; 32]),
            bid_price_nanocents: 20_000,
            reported_latency_us: 18_000,
            jurisdiction_mask: JURISDICTION_APAC_STRICT,
            carbon_efficiency_bps: 900,
        },
        // Feasible bid 1 (Winner)
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xE2; 32]),
            bid_price_nanocents: 25_000,
            reported_latency_us: 10_000,
            jurisdiction_mask: JURISDICTION_APAC_STRICT,
            carbon_efficiency_bps: 850,
        },
        // Feasible bid 2 (Second price)
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xE3; 32]),
            bid_price_nanocents: 35_000,
            reported_latency_us: 11_000,
            jurisdiction_mask: JURISDICTION_APAC_STRICT,
            carbon_efficiency_bps: 820,
        },
        // Filtered out: wrong jurisdiction (EU_GDPR != APAC_STRICT)
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xE4; 32]),
            bid_price_nanocents: 15_000,
            reported_latency_us: 9_000,
            jurisdiction_mask: JURISDICTION_EU_GDPR,
            carbon_efficiency_bps: 950,
        },
    ];

    let feasible = engine
        .execute_step1_intent_policy_decomposition(&policy, &bids)
        .expect("decomposition");
    assert_eq!(feasible.len(), 2);
    assert_eq!(feasible[0].relay_hgei, HgeiV3([0xE2; 32]));
    assert_eq!(feasible[1].relay_hgei, HgeiV3([0xE3; 32]));

    let (winner, clearing_price, auction_root) = engine
        .execute_step2_vcg_path_auction(&feasible)
        .expect("vcg");
    assert_eq!(winner.relay_hgei, HgeiV3([0xE2; 32]));
    assert_eq!(clearing_price, 35_000); // Second price of feasible bids
    assert_ne!(auction_root, [0u8; 32]);
}

#[test]
fn integration_stage86_path_lease_sla_enforcement_and_full_lifecycle() {
    let auth_key = [0x66u8; 32];
    let origin = HgeiV3([0x23u8; 32]);
    let dest = HgeiV3([0x45u8; 32]);
    let engine = IntentRoutingEngine::new(auth_key, origin, dest);

    let policy = IntentRoutingPolicy {
        max_latency_us: 20_000,
        max_price_nanocents: 30_000, // Strict budget
        required_jurisdiction_mask: JURISDICTION_GLOBAL_NEUTRAL,
        min_carbon_efficiency_bps: 700,
    };

    // Bids where clearing price will exceed policy limit
    let expensive_bids = vec![
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xF1; 32]),
            bid_price_nanocents: 25_000, // Winner bids within budget
            reported_latency_us: 10_000,
            jurisdiction_mask: JURISDICTION_GLOBAL_NEUTRAL,
            carbon_efficiency_bps: 800,
        },
        CandidateRelayBid {
            relay_hgei: HgeiV3([0xF2; 32]),
            bid_price_nanocents: 38_000, // Second price exceeds budget (38k > 30k)
            reported_latency_us: 11_000,
            jurisdiction_mask: JURISDICTION_GLOBAL_NEUTRAL,
            carbon_efficiency_bps: 800,
        },
    ];

    // Auction clearing price must not exceed policy max price
    let err = engine.run_full_intent_routing(&policy, &expensive_bids, 1_000_000);
    assert_eq!(
        err,
        Err(IntentRoutingError::PriceCeilingExceeded {
            clearing_nanocents: 38_000,
            max_nanocents: 30_000
        })
    );
}
