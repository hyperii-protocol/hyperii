//! HyperII v3.0 Stage 52 Integration Tests: Delay-Tolerant Networking (DTN) Bundle Protocol & Sleepy-Node Custody Storage (`ADR-338`)

#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::dtn_bundle::{
    CustodyTransferStatus, DtnBundleDescriptor, DtnCustodyRouter, DtnError, DtnPriorityClass,
    SleepSchedule,
};

#[test]
fn integration_stage52_multi_hop_custody_transfer_and_storage_release() {
    let auth_key = [0x55u8; 32];
    let node_src = HgeiV3([0x01; 32]);
    let relay_1 = HgeiV3([0x02; 32]);
    let relay_2 = HgeiV3([0x03; 32]);
    let node_dst = HgeiV3([0x04; 32]);

    let mut router1 = DtnCustodyRouter::new(relay_1, 500_000);
    let mut router2 = DtnCustodyRouter::new(relay_2, 500_000);

    let bundle_id = [0x99u8; 32];
    let payload = b"URGENT_TELEMETRY_PAYLOAD_FOR_REMOTE_OUTPOST".to_vec();

    // Source initiates bundle with Custody Requested
    let b0 = DtnBundleDescriptor::new_signed(
        bundle_id,
        node_src,
        node_dst,
        node_src,
        1000,
        20_000, // 20k HLC expiration
        payload.len() as u64,
        0,
        DtnPriorityClass::Expedited,
        CustodyTransferStatus::Requested,
        [0; 2],
        &auth_key,
    );

    // Hop 1: Relay 1 accepts custody
    let receipt1 = router1
        .accept_custody(b0, payload.clone(), 1050, &auth_key)
        .expect("Relay 1 accepts custody");
    assert_eq!(receipt1.custodian_hgei, relay_1);
    assert!(receipt1.verify(&auth_key));
    assert_eq!(router1.total_custodial_bundles(), 1);

    // Hop 2: Relay 1 forwards to Relay 2 with incremented hop count
    let b1 = DtnBundleDescriptor::new_signed(
        bundle_id,
        node_src,
        node_dst,
        relay_1,
        1050,
        20_000,
        payload.len() as u64,
        1,
        DtnPriorityClass::Expedited,
        CustodyTransferStatus::Requested,
        [0; 2],
        &auth_key,
    );

    let receipt2 = router2
        .accept_custody(b1, payload.clone(), 1100, &auth_key)
        .expect("Relay 2 accepts custody");
    assert_eq!(receipt2.custodian_hgei, relay_2);
    assert!(receipt2.verify(&auth_key));
    assert_eq!(router2.total_custodial_bundles(), 1);

    // Relay 1 receives receipt2 -> releases its custody and frees internal buffers
    router1
        .release_custody(&bundle_id)
        .expect("Relay 1 releases custody");
    assert_eq!(router1.total_custodial_bundles(), 0);
    assert_eq!(router1.current_bytes, 0);
}

#[test]
fn integration_stage52_sleepy_node_wake_drain_and_ttl_expiration() {
    let auth_key = [0x77u8; 32];
    let parent_relay = HgeiV3([0xAA; 32]);
    let sleepy_sensor = HgeiV3([0x55; 32]);

    let mut router = DtnCustodyRouter::new(parent_relay, 1_000_000);
    let schedule = SleepSchedule {
        wake_interval_ms: 5000,
        duty_cycle_permille: 20, // 2% duty cycle
        next_wake_hlc: 5000,
        beacon_channel: 38,
    };
    router.register_sleepy_node(sleepy_sensor, schedule);

    // Bundle 1: Valid long TTL (expiration = 10,000)
    let b_valid = DtnBundleDescriptor::new_signed(
        [0x01; 32],
        HgeiV3([0x10; 32]),
        sleepy_sensor,
        parent_relay,
        3000,
        10_000,
        128,
        1,
        DtnPriorityClass::Normal,
        CustodyTransferStatus::Requested,
        [0; 2],
        &auth_key,
    );
    router
        .accept_custody(b_valid, vec![0x11; 128], 3000, &auth_key)
        .unwrap();

    // Bundle 2: Short TTL (expiration = 4000, will expire before wake window at 5000)
    let b_short = DtnBundleDescriptor::new_signed(
        [0x02; 32],
        HgeiV3([0x10; 32]),
        sleepy_sensor,
        parent_relay,
        3000,
        4000, // Expired before wake window
        128,
        1,
        DtnPriorityClass::Bulk,
        CustodyTransferStatus::Requested,
        [0; 2],
        &auth_key,
    );
    router
        .accept_custody(b_short, vec![0x22; 128], 3000, &auth_key)
        .unwrap();

    assert_eq!(router.total_custodial_bundles(), 2);

    // Sleepy sensor beacons at HLC = 5020 (active wake window)
    // Expectation: Bundle 1 delivered, Bundle 2 purged due to expiration
    let delivered = router.drain_sleepy_node(&sleepy_sensor, 5020);
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0.bundle_id, [0x01; 32]);
    assert_eq!(delivered[0].1, vec![0x11; 128]);
}

#[test]
fn integration_stage52_208_byte_wire_codec_and_tamper_rejection() {
    let auth_key = [0x66u8; 32];
    let bundle = DtnBundleDescriptor::new_signed(
        [0x77; 32],
        HgeiV3([0x11; 32]),
        HgeiV3([0x22; 32]),
        HgeiV3([0x33; 32]),
        1234,
        9876,
        1024,
        2,
        DtnPriorityClass::NetworkControl,
        CustodyTransferStatus::Accepted,
        [0xAA, 0xBB],
        &auth_key,
    );

    let wire = bundle.to_wire_bytes();
    assert_eq!(wire.len(), DtnBundleDescriptor::WIRE_LEN);
    assert_eq!(wire.len(), 208);

    let decoded = DtnBundleDescriptor::from_wire_bytes(&wire).expect("decoding succeeds");
    assert_eq!(decoded.bundle_id, [0x77; 32]);
    assert_eq!(decoded.priority_class, DtnPriorityClass::NetworkControl);
    assert_eq!(decoded.custody_status, CustodyTransferStatus::Accepted);
    assert_eq!(decoded.reserved_flags, [0xAA, 0xBB]);
    assert!(decoded.verify_mac(&auth_key));

    // Tamper test 1: Invalid Magic
    let mut corrupt_magic = wire;
    corrupt_magic[0] ^= 0xFF;
    assert_eq!(
        DtnBundleDescriptor::from_wire_bytes(&corrupt_magic),
        Err(DtnError::InvalidMagic)
    );

    // Tamper test 2: Invalid MAC
    let mut corrupt_mac = wire;
    corrupt_mac[180] ^= 0x01;
    let decoded_bad_mac = DtnBundleDescriptor::from_wire_bytes(&corrupt_mac).unwrap();
    assert!(!decoded_bad_mac.verify_mac(&auth_key));
}
