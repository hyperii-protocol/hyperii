#![forbid(unsafe_code)]
//! # Stage 72 Integration Tests — 2-Hop Oblivious Relaying & 1 KiB Preemptive DRR (ADR-308, HIGH-308)

use hyperii_crypto::{blake3_hash, HgeiV3};
use hyperii_hnx::oblivious_relay::{
    ObliviousRelayDescriptor, ObliviousRelayEngine, OhrSession, PreemptiveDrrScheduler,
    DEFAULT_DRR_QUANTUM_BYTES, FLAG_EGRESS_ROUTED, FLAG_INGRESS_AUTHENTICATED,
    FLAG_PREEMPTION_ACTIVE, FLAG_UNLINKABILITY_PRESERVED, OBLIVIOUS_RELAY_MAGIC,
    RELAY_MODE_TCP_DRR_PREEMPTIVE, WIRE_LEN,
};

#[test]
fn integration_stage72_2hop_oblivious_unlinking_and_e2e_delivery() {
    let client = HgeiV3([0x11; 32]);
    let ingress_relay = HgeiV3([0x22; 32]);
    let egress_relay = HgeiV3([0x33; 32]);
    let target_service = HgeiV3([0x44; 32]);

    let ingress_key = [0x55u8; 32];
    let egress_key = [0x66u8; 32];

    let session = OhrSession::new(client, ingress_relay, egress_relay, target_service, 8821);
    let application_payload = b"hyperii-v3-e2e-encrypted-confidential-order-9912";

    // 1. Client wraps packet in 2-hop onion envelope
    let outer_wire = session.wrap_packet(application_payload, &ingress_key, &egress_key);

    // 2. Ingress Relay Hop ($R_1$)
    let r1 = ObliviousRelayEngine::new(ingress_relay, ingress_key);
    let (r2_hop, middle_wire) = r1.process_ingress_hop(&outer_wire).expect("r1 process");
    assert_eq!(r2_hop, egress_relay);

    // Assert R1 cannot decrypt or verify middle_wire with its key
    assert!(r1.process_ingress_hop(&middle_wire).is_err());

    // 3. Egress Relay Hop ($R_2$)
    let r2 = ObliviousRelayEngine::new(egress_relay, egress_key);
    let (dest_hop, delivered_payload) = r2.process_egress_hop(&middle_wire).expect("r2 process");
    assert_eq!(dest_hop, target_service);
    assert_eq!(delivered_payload, application_payload);

    // Assert R2 cannot decrypt outer_wire
    assert!(r2.process_egress_hop(&outer_wire).is_err());
}

#[test]
fn integration_stage72_drr_1kib_preemptive_scheduling_under_bulk_flood() {
    let mut sched = PreemptiveDrrScheduler::new(DEFAULT_DRR_QUANTUM_BYTES as usize);

    // 1. Flood with 10 bulk packets on Q3 (10 * 1000B = 10,000B bulk stream)
    for i in 0..10 {
        let mut bulk_pkt = vec![0xB3; 1000];
        bulk_pkt[0] = i as u8;
        sched.enqueue(3, bulk_pkt).expect("enqueue bulk");
    }
    assert_eq!(sched.total_queued(), 10);

    // 2. Interleave urgent control and interactive RPC packets
    let ctrl_pkt = vec![0xC0; 128];
    let rpc_pkt = vec![0xC1; 256];
    sched.enqueue(0, ctrl_pkt.clone()).expect("enqueue ctrl");
    sched.enqueue(1, rpc_pkt.clone()).expect("enqueue rpc");

    assert_eq!(sched.total_queued(), 12);

    // 3. Dequeue batch: Control packet (Q0) MUST preempt Q3 immediately
    let batch1 = sched.dequeue_batch(2048);
    assert!(!batch1.is_empty());
    assert_eq!(batch1[0], ctrl_pkt);

    // 4. Dequeue next batch: RPC packet (Q1) MUST preempt Q3
    let batch2 = sched.dequeue_batch(2048);
    assert!(!batch2.is_empty());
    assert_eq!(batch2[0], rpc_pkt);

    // 5. Subsequent dequeues service remaining bulk stream
    let batch3 = sched.dequeue_batch(2048);
    assert!(!batch3.is_empty());
    assert_eq!(batch3[0][1..], vec![0xB3; 999]);
}

#[test]
fn integration_stage72_oblivious_relay_descriptor_wire_codec_and_tamper_matrix() {
    let auth_key = [0x99u8; 32];
    let in_hgei = HgeiV3([0xAA; 32]);
    let eg_hgei = HgeiV3([0xBB; 32]);
    let tg_hgei = HgeiV3([0xCC; 32]);
    let pkt_hash = blake3_hash(b"test-inner-payload-data");
    let ticket = [0xEE; 32];

    let desc = ObliviousRelayDescriptor::new_signed(
        RELAY_MODE_TCP_DRR_PREEMPTIVE,
        FLAG_INGRESS_AUTHENTICATED
            | FLAG_EGRESS_ROUTED
            | FLAG_PREEMPTION_ACTIVE
            | FLAG_UNLINKABILITY_PRESERVED,
        DEFAULT_DRR_QUANTUM_BYTES,
        1,
        77123,
        in_hgei,
        eg_hgei,
        tg_hgei,
        pkt_hash,
        ticket,
    );

    let wire = desc.to_bytes(&auth_key);
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &OBLIVIOUS_RELAY_MAGIC);

    let decoded = ObliviousRelayDescriptor::from_bytes(&wire, &auth_key).expect("decode");
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.relay_mode, RELAY_MODE_TCP_DRR_PREEMPTIVE);
    assert_eq!(decoded.session_id, 77123);
    assert_eq!(decoded.drr_quantum_bytes, 1024);
    assert_eq!(decoded.target_service_hgei, tg_hgei);

    // Tamper sweep across 16 critical byte offsets
    for offset in [
        0, 4, 5, 6, 8, 10, 11, 12, 20, 52, 84, 116, 148, 180, 191, 192,
    ] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            ObliviousRelayDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tamper at offset {offset} must fail MAC verification"
        );
    }
}
