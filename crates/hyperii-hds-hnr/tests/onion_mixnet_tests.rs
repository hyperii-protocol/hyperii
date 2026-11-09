#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::onion_mixnet::{
    OnionMixnetDescriptor, OnionMixnetEngine, MAX_MIXNET_LATENCY_NS, MIN_MIX_HOP_COUNT,
    ONION_MIXNET_WIRE_LEN,
};

#[test]
fn integration_stage99_onion_mixnet_multi_hop_covert_routing() {
    let auth_key = [0x99u8; 32];
    let relay = HgeiV3([0xAAu8; 32]);
    let engine = OnionMixnetEngine::new(relay, auth_key);

    let route = vec![
        [0x10u8; 32],
        [0x20u8; 32],
        [0x30u8; 32],
        [0x40u8; 32],
        [0x50u8; 32],
    ];
    let payload = b"secret_edge_covert_telemetry_payload_99";

    // Step 1: Encapsulate
    let (ephem, tag) = engine
        .execute_step1_encapsulate_onion_packet(1, payload, &route, 450)
        .expect("step 1 ok");

    // Step 2: Peel & mix
    let inner_mac = engine
        .execute_step2_peel_and_mix_hop(1, tag, ephem, &[0xDEu8; 32])
        .expect("step 2 ok");

    // Step 3: Terminal delivery
    let desc = engine
        .execute_step3_terminal_deliver_and_latch(
            1,
            route.len() as u16,
            450,
            1280,
            ephem,
            tag,
            inner_mac,
            payload,
        )
        .expect("step 3 ok");

    assert_eq!(desc.onion_circuit_slot, 1);
    assert_eq!(desc.mix_hop_count, 5);
    assert!(desc.mix_hop_count as usize >= MIN_MIX_HOP_COUNT);
    assert_eq!(desc.packet_payload_bytes, 1280);
    assert_eq!(desc.poisson_delay_micros, 450);
    assert!(engine.verify_mixnet_descriptor(&desc).is_ok());
    assert_eq!(desc.to_bytes().len(), ONION_MIXNET_WIRE_LEN);
}

#[test]
fn integration_stage99_onion_mixnet_tampered_mac_and_bit_flip() {
    let auth_key = [0x66u8; 32];
    let relay = HgeiV3([0xBBu8; 32]);
    let engine = OnionMixnetEngine::new(relay, auth_key);

    let route = vec![[0x01u8; 32], [0x02u8; 32], [0x03u8; 32]];
    let (ephem, tag) = engine
        .execute_step1_encapsulate_onion_packet(1, b"tamper_proof_cell", &route, 150)
        .expect("step 1 ok");
    let inner_mac = engine
        .execute_step2_peel_and_mix_hop(1, tag, ephem, &[0xFAu8; 32])
        .expect("step 2 ok");
    let desc = engine
        .execute_step3_terminal_deliver_and_latch(
            1,
            route.len() as u16,
            150,
            1280,
            ephem,
            tag,
            inner_mac,
            b"tamper_proof_cell",
        )
        .expect("step 3 ok");

    let wire = desc.to_bytes();

    // 16-point single bit flip tamper verification
    for i in 0..16 {
        let bit_index = (i * 12 * 8) % (192 * 8);
        let byte_pos = bit_index / 8;
        let bit_pos = bit_index % 8;

        let mut tampered = wire;
        tampered[byte_pos] ^= 1 << bit_pos;

        let res = OnionMixnetDescriptor::from_bytes(&tampered);
        if let Ok(tampered_desc) = res {
            assert!(
                tampered_desc.verify_mac(&auth_key).is_err(),
                "bit flip at byte {} bit {} must fail MAC",
                byte_pos,
                bit_pos
            );
        }
    }
}

#[test]
fn integration_stage99_onion_mixnet_latency_slo_and_regression_enforcement() {
    let auth_key = [0x44u8; 32];
    let relay = HgeiV3([0xCCu8; 32]);
    let engine = OnionMixnetEngine::new(relay, auth_key);

    let route = vec![[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
    let (ephem, tag) = engine
        .execute_step1_encapsulate_onion_packet(1, b"latency_slo_test", &route, 200)
        .expect("step 1 ok");
    let inner_mac = engine
        .execute_step2_peel_and_mix_hop(1, tag, ephem, &[0x55u8; 32])
        .expect("step 2 ok");
    let desc = engine
        .execute_step3_terminal_deliver_and_latch(
            1,
            route.len() as u16,
            200,
            1280,
            ephem,
            tag,
            inner_mac,
            b"latency_slo_test",
        )
        .expect("step 3 ok");

    assert!(
        desc.execution_latency_ns <= MAX_MIXNET_LATENCY_NS,
        "latency {} ns exceeded budget {} ns",
        desc.execution_latency_ns,
        MAX_MIXNET_LATENCY_NS
    );
}
