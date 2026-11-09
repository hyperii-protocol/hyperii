//! Stage 101 Integration Tests: Zero-Knowledge Decentralized Proof-of-Transit (PoT) & Multi-Hop Path Auditing
//!
//! Validates:
//! 1. Multi-hop path attestation and ZK route compliance lifecycle.
//! 2. 16-point single-bit flip tamper matrix rejecting all corrupted wire descriptors.
//! 3. Latency SLO bound (<10.0 ms) and monotonic sequence progression.

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::proof_of_transit::{
    ProofOfTransitDescriptor, ProofOfTransitEngine, ProofOfTransitError,
    FLAG_ALL_COMPLETED as FLAG_POT_ALL_COMPLETED, MAX_TRANSIT_LATENCY_NS, MIN_TRANSIT_HOP_COUNT,
    POT_JURISDICTION_EU_GDPR, POT_JURISDICTION_GLOBAL_SLA_TIER1, POT_JURISDICTION_US_FEDRAMP,
    PROOF_OF_TRANSIT_MAGIC, PROOF_OF_TRANSIT_WIRE_LEN,
};

#[test]
fn integration_stage101_multi_hop_path_attestation_lifecycle() {
    let auth_key = [0x42u8; 32];
    let origin = HgeiV3([0xAAu8; 32]);
    let dest = HgeiV3([0xBBu8; 32]);
    let mut engine = ProofOfTransitEngine::new(origin, auth_key);

    let hops = vec![
        HgeiV3([0x11u8; 32]),
        HgeiV3([0x22u8; 32]),
        HgeiV3([0x33u8; 32]),
        HgeiV3([0x44u8; 32]),
        HgeiV3([0x55u8; 32]),
    ];
    let payload = b"cross_border_regulated_payment_order_payload";

    // Step 1: Hop-by-hop witness accumulation
    let path_com = engine
        .execute_step1_accumulate_hop_witness(&hops, payload)
        .expect("step 1 accumulation");
    assert_ne!(path_com, [0u8; 32]);

    // Step 2: ZK path verification
    let jurisdiction_mask = POT_JURISDICTION_EU_GDPR | POT_JURISDICTION_GLOBAL_SLA_TIER1;
    let allowed_mask =
        POT_JURISDICTION_EU_GDPR | POT_JURISDICTION_US_FEDRAMP | POT_JURISDICTION_GLOBAL_SLA_TIER1;
    let zk_root = engine
        .execute_step2_verify_zk_path_proof(&path_com, jurisdiction_mask, allowed_mask)
        .expect("step 2 zk verification");
    assert_ne!(zk_root, [0u8; 32]);

    // Step 3: Latch transit SLA
    let payload_digest = hyperii_crypto::blake3_hash(payload);
    let desc = engine
        .execute_step3_latch_transit_sla(
            origin,
            dest,
            1001,
            hops.len() as u16,
            jurisdiction_mask,
            3800,
            12_000,
            path_com,
            zk_root,
            payload_digest,
        )
        .expect("step 3 latch");

    assert_eq!(desc.magic, PROOF_OF_TRANSIT_MAGIC);
    assert_eq!(desc.version, 1);
    assert_eq!(desc.stage_flags, FLAG_POT_ALL_COMPLETED);
    assert_eq!(desc.traversed_hop_count, 5);
    assert_eq!(desc.transit_sequence_id, 1001);
    assert!(desc.execution_latency_ns < MAX_TRANSIT_LATENCY_NS);

    assert!(engine.verify_transit_descriptor(&desc).is_ok());
}

#[test]
fn integration_stage101_proof_of_transit_16_point_tamper_matrix() {
    let auth_key = [0x99u8; 32];
    let origin = HgeiV3([0x12u8; 32]);
    let dest = HgeiV3([0x34u8; 32]);
    let mut engine = ProofOfTransitEngine::new(origin, auth_key);

    let hops = vec![
        HgeiV3([0x01u8; 32]),
        HgeiV3([0x02u8; 32]),
        HgeiV3([0x03u8; 32]),
    ];
    let payload = b"critical_mission_payload";
    let path_com = engine
        .execute_step1_accumulate_hop_witness(&hops, payload)
        .unwrap();
    let zk_root = engine
        .execute_step2_verify_zk_path_proof(
            &path_com,
            POT_JURISDICTION_EU_GDPR,
            POT_JURISDICTION_EU_GDPR,
        )
        .unwrap();
    let payload_digest = hyperii_crypto::blake3_hash(payload);

    let desc = engine
        .execute_step3_latch_transit_sla(
            origin,
            dest,
            1,
            hops.len() as u16,
            POT_JURISDICTION_EU_GDPR,
            2500,
            10_000,
            path_com,
            zk_root,
            payload_digest,
        )
        .unwrap();

    let canonical_bytes = desc.to_bytes();
    assert_eq!(canonical_bytes.len(), PROOF_OF_TRANSIT_WIRE_LEN);

    // 16 points across the 224-byte wire frame:
    let tamper_offsets = [
        0,   // magic[0]
        3,   // magic[3]
        4,   // version
        5,   // stage_flags
        7,   // traversed_hop_count[1]
        11,  // transit_sequence_id[3]
        15,  // jurisdiction_compliance_mask[3]
        23,  // cumulative_latency_micros[7]
        31,  // execution_latency_ns[7]
        45,  // origin_node_hgei[13]
        75,  // destination_node_hgei[11]
        110, // blinded_path_commitment[14]
        140, // zk_transit_proof_root[12]
        175, // packet_payload_digest[15]
        200, // mac[8]
        223, // mac[31]
    ];

    assert_eq!(tamper_offsets.len(), 16);

    for &offset in &tamper_offsets {
        let mut tampered = canonical_bytes;
        tampered[offset] ^= 0x01; // single-bit flip

        let decode_result = ProofOfTransitDescriptor::from_bytes(&tampered);
        match decode_result {
            Ok(tampered_desc) => {
                let verify_result = engine.verify_transit_descriptor(&tampered_desc);
                assert!(
                    verify_result.is_err(),
                    "Tampered offset {} should fail verification, but passed!",
                    offset
                );
            }
            Err(_) => {
                // Rejected immediately at wire decoder level (e.g., magic/version/flags)
            }
        }
    }
}

#[test]
fn integration_stage101_proof_of_transit_latency_slo_and_regression_enforcement() {
    let auth_key = [0xFEu8; 32];
    let origin = HgeiV3([0x55u8; 32]);
    let dest = HgeiV3([0x66u8; 32]);
    let mut engine = ProofOfTransitEngine::new(origin, auth_key);

    let hops = vec![
        HgeiV3([0x71u8; 32]),
        HgeiV3([0x72u8; 32]),
        HgeiV3([0x73u8; 32]),
    ];
    assert!(hops.len() >= MIN_TRANSIT_HOP_COUNT);

    let path_com = engine
        .execute_step1_accumulate_hop_witness(&hops, b"data")
        .unwrap();
    let zk_root = engine
        .execute_step2_verify_zk_path_proof(
            &path_com,
            POT_JURISDICTION_EU_GDPR,
            POT_JURISDICTION_EU_GDPR,
        )
        .unwrap();
    let payload_digest = [0x5Au8; 32];

    // Monotonic sequence advancement
    for seq in 1..=10 {
        let desc = engine
            .execute_step3_latch_transit_sla(
                origin,
                dest,
                seq,
                hops.len() as u16,
                POT_JURISDICTION_EU_GDPR,
                1000 + (seq as u64) * 100,
                20_000,
                path_com,
                zk_root,
                payload_digest,
            )
            .expect("advancing sequence");
        assert_eq!(desc.transit_sequence_id, seq);
        assert!(desc.execution_latency_ns < MAX_TRANSIT_LATENCY_NS);
    }

    // Monotonic regression rejection
    assert_eq!(
        engine.execute_step3_latch_transit_sla(
            origin,
            dest,
            10, // equal to last
            hops.len() as u16,
            POT_JURISDICTION_EU_GDPR,
            1000,
            20_000,
            path_com,
            zk_root,
            payload_digest,
        ),
        Err(ProofOfTransitError::InvalidSequenceProgression {
            previous: 10,
            attempted: 10,
        })
    );
}
