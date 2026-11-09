#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::fair_sequencing::{
    FairSequencingDescriptor, FairSequencingEngine, FairSequencingError, FAIR_SEQUENCING_WIRE_LEN,
    MAX_DEFAULT_SLIPPAGE_BPS, MAX_SEQUENCING_LATENCY_NS,
};

#[test]
fn integration_stage98_fair_sequencing_multi_batch_consensus() {
    let auth_key = [0x7Eu8; 32];
    let sequencer = HgeiV3([0xAAu8; 32]);
    let engine = FairSequencingEngine::new(sequencer, auth_key);

    // Slot 1: Batch of 3 orders
    let orders1 = vec![[0x11u8; 32], [0x12u8; 32], [0x13u8; 32]];
    let commit1 = engine
        .execute_step1_ingest_encrypted_orders(1, &orders1)
        .expect("Slot 1 Step 1 ok");
    let timestamps1 = vec![1000, 1002, 1004];
    let graph1 = engine
        .execute_step2_build_precedence_graph(1, commit1, &timestamps1)
        .expect("Slot 1 Step 2 ok");
    let desc1 = engine
        .execute_step3_reveal_and_execute_batch(
            1,
            [0xA1u8; 16],
            orders1.len() as u16,
            commit1,
            graph1,
            &[0x51u8; 32],
            12,
            50,
        )
        .expect("Slot 1 Step 3 ok");

    assert_eq!(desc1.fair_sequencing_slot, 1);
    assert_eq!(desc1.sequenced_order_count, 3);
    assert!(engine.verify_sequencing_descriptor(&desc1).is_ok());

    // Slot 2: Batch of 2 orders
    let orders2 = vec![[0x21u8; 32], [0x22u8; 32]];
    let commit2 = engine
        .execute_step1_ingest_encrypted_orders(2, &orders2)
        .expect("Slot 2 Step 1 ok");
    let timestamps2 = vec![2000, 2005];
    let graph2 = engine
        .execute_step2_build_precedence_graph(2, commit2, &timestamps2)
        .expect("Slot 2 Step 2 ok");
    let desc2 = engine
        .execute_step3_reveal_and_execute_batch(
            2,
            [0xA2u8; 16],
            orders2.len() as u16,
            commit2,
            graph2,
            &[0x52u8; 32],
            18,
            50,
        )
        .expect("Slot 2 Step 3 ok");

    assert_eq!(desc2.fair_sequencing_slot, 2);
    assert_eq!(engine.current_slot(), 2);
    assert_ne!(
        desc1.ordered_execution_state_hash,
        desc2.ordered_execution_state_hash
    );
    assert!(engine.verify_sequencing_descriptor(&desc2).is_ok());
}

#[test]
fn integration_stage98_fair_sequencing_tampered_mac_and_bit_flip() {
    let auth_key = [0x8Fu8; 32];
    let sequencer = HgeiV3([0xBBu8; 32]);
    let engine = FairSequencingEngine::new(sequencer, auth_key);

    let orders = vec![[0x01u8; 32], [0x02u8; 32]];
    let commit = engine
        .execute_step1_ingest_encrypted_orders(1, &orders)
        .expect("Step 1");
    let graph = engine
        .execute_step2_build_precedence_graph(1, commit, &[100, 200])
        .expect("Step 2");
    let desc = engine
        .execute_step3_reveal_and_execute_batch(
            1,
            [0x11u8; 16],
            orders.len() as u16,
            commit,
            graph,
            &[0x33u8; 32],
            10,
            50,
        )
        .expect("Step 3");

    let mut raw = desc.to_bytes();
    assert_eq!(raw.len(), FAIR_SEQUENCING_WIRE_LEN);

    // Bit flip at offset 12 (mev_arbitrage_delta_bps)
    raw[12] ^= 0x01;
    let tampered = FairSequencingDescriptor::from_bytes(&raw).expect("Parses wire format");
    assert_eq!(
        tampered.verify_mac(&auth_key),
        Err(FairSequencingError::MacVerificationFailed)
    );

    // Corrupted magic
    raw[0] = 0x00;
    assert_eq!(
        FairSequencingDescriptor::from_bytes(&raw),
        Err(FairSequencingError::InvalidMagic)
    );
}

#[test]
fn integration_stage98_fair_sequencing_latency_slo_and_regression_enforcement() {
    let auth_key = [0x9Du8; 32];
    let sequencer = HgeiV3([0xCCu8; 32]);
    let engine = FairSequencingEngine::new(sequencer, auth_key);

    let orders = vec![[0xAAu8; 32]];
    let commit = engine
        .execute_step1_ingest_encrypted_orders(10, &orders)
        .expect("Step 1");
    let graph = engine
        .execute_step2_build_precedence_graph(10, commit, &[500])
        .expect("Step 2");
    let desc = engine
        .execute_step3_reveal_and_execute_batch(
            10,
            [0x22u8; 16],
            1,
            commit,
            graph,
            &[0x44u8; 32],
            5,
            MAX_DEFAULT_SLIPPAGE_BPS,
        )
        .expect("Step 3 ok");

    assert_eq!(engine.current_slot(), 10);
    assert!(desc.execution_latency_ns <= MAX_SEQUENCING_LATENCY_NS);

    // Slot regression rejection (slot 10 again, and slot 9)
    let reg1 = engine.execute_step1_ingest_encrypted_orders(10, &orders);
    assert_eq!(
        reg1,
        Err(FairSequencingError::InvalidSlotProgression {
            previous: 10,
            attempted: 10,
        })
    );

    let reg2 = engine.execute_step1_ingest_encrypted_orders(9, &orders);
    assert_eq!(
        reg2,
        Err(FairSequencingError::InvalidSlotProgression {
            previous: 10,
            attempted: 9,
        })
    );

    // Forward progression (slot 11) succeeds
    let fwd = engine.execute_step1_ingest_encrypted_orders(11, &orders);
    assert!(fwd.is_ok());
}
