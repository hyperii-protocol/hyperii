#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hnx` Transport Framing, CPCP, FLIP & HCache (`ADR-309..321`)

use hyperii_crypto::{DomainContext, HgeiV3};
use hyperii_hnx::{
    compute_decorrelated_jitter_ms, open_short_packet, seal_short_packet, ClassCreditPools,
    DualClockEnvelope, FlipDecision, FlipGatekeeper, HCacheManifest, HnxLiveEndpoint, HnxPathState,
    HnxShortHeaderV3, LiveRpcOp, LiveRpcRequest, TrafficClass,
};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::thread;

#[test]
fn integration_per_path_pn_and_cpcp_credit_isolation() {
    let hdr = HnxShortHeaderV3 {
        key_phase: true,
        spin_bit: false,
        pn_byte_len: 2,
        traffic_class: TrafficClass::P0Control,
        path_id: 9,
        key_epoch_lo: 42,
        dcid: 0x1122334455667788,
        truncated_pn: 0x1234,
    };
    let mut wire = [0u8; 16];
    hdr.encode(&mut wire);
    let dec = HnxShortHeaderV3::decode(&wire).unwrap();
    assert_eq!(dec, hdr);
    assert_eq!(dec.reconstruct_full_pn(0x0001_1200), 0x0001_1234);

    let mut pools = ClassCreditPools::new_standard();
    assert!(pools.try_acquire(TrafficClass::P0Control, 1024));
    pools.release(TrafficClass::P0Control, 1024);
}

#[test]
fn integration_flip_hcache_and_reconnect_jitter() {
    let mut flip = FlipGatekeeper::new();
    let key = 0x9988_7766u128;
    let params = [0xAAu8; 32];
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::ExecuteFirstTime { fencing_token: 10 }
    );
    flip.complete_execution(key, 10, [0xEE; 32]).unwrap();
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::ReplayCachedResult([0xEE; 32])
    );

    let origin_sk = [0x77u8; 32];
    let origin_pk = DomainContext::HcacheBlindManifest.derive_public_key(&origin_sk);
    let payload = vec![0x5A; 2048];
    let manifest = HCacheManifest::sign_origin(
        HgeiV3([0x11; 32]),
        &origin_sk,
        1,
        [0x22; 32],
        &payload,
        2_000,
    );
    assert!(manifest.verify(&origin_pk, &payload, 1_000));

    let mut env = DualClockEnvelope::new(200_000, 1_000_000);
    env.deduct_local_dwell_us(50_000, 10_000).unwrap();
    assert_eq!(env.remaining_budget_us, 140_000);

    let jitter = compute_decorrelated_jitter_ms(100, 190, 12345);
    assert!((25..=30_000).contains(&jitter));
}

#[test]
fn integration_aead_short_packet_32b_overhead_and_anti_replay_window() {
    let key = [0x42u8; 32];
    let iv = [0x24u8; 12];
    let mut rx_state = HnxPathState::new(3);
    let hdr = HnxShortHeaderV3 {
        key_phase: false,
        spin_bit: true,
        pn_byte_len: 1,
        traffic_class: TrafficClass::P1RealtimeRpc,
        path_id: 3,
        key_epoch_lo: 1,
        dcid: 0xAABB_CCDD_EEFF_0011,
        truncated_pn: 10,
    };
    let payload = b"HES_ALIGNED_PAYLOAD_V3";
    let wire = seal_short_packet(&hdr, 10, &key, &iv, payload);
    // Exact 32-byte wire overhead (16B Header + 16B AEAD Tag — ADR-005)
    assert_eq!(wire.len(), payload.len() + 32);

    let (dec_hdr, full_pn, dec_payload) =
        open_short_packet(&wire, &mut rx_state, &key, &iv).unwrap();
    assert_eq!(dec_hdr, hdr);
    assert_eq!(full_pn, 10);
    assert_eq!(dec_payload, payload);

    // Exact replay is rejected by the 64-packet sliding bitmap without state corruption
    assert!(open_short_packet(&wire, &mut rx_state, &key, &iv).is_err());

    // Tampered 16B header AAD is rejected in constant time
    let mut hdr_next = hdr;
    hdr_next.truncated_pn = 11;
    let mut tampered = seal_short_packet(&hdr_next, 11, &key, &iv, payload);
    tampered[0] ^= 0x01; // Flip traffic_class bit in AAD
    assert!(open_short_packet(&tampered, &mut rx_state, &key, &iv).is_err());
}

#[test]
fn integration_live_udp_and_tcp_socket_rpc_with_flip_fencing() {
    let session_secret = [0x5Au8; 32];
    let dcid = 0xCAFE_BABE_1234_5678u64;

    // 1. Live UDP Loopback Session (3 RPCs: GET, ACT first-time, ACT stale zombie fence)
    let server_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_udp_addr = server_udp.local_addr().unwrap();
    let server_handle = thread::spawn(move || {
        let mut srv = HnxLiveEndpoint::new(dcid, &session_secret, 1);
        srv.serve_udp_requests(&server_udp, 3).unwrap()
    });

    let client_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut cli = HnxLiveEndpoint::new(dcid, &session_secret, 1);

    let get_resp = cli
        .call_udp(
            &client_udp,
            server_udp_addr,
            &LiveRpcRequest {
                op: LiveRpcOp::Get,
                op_id: 101,
                idempotency_key: 0,
                fencing_token: 0,
                deadline_budget_us: 50_000,
                payload: b"order:9001".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(get_resp.status_code, 0);
    assert!(get_resp.payload.starts_with(b"HNX_GET_OK:"));

    let act_ok = cli
        .call_udp(
            &client_udp,
            server_udp_addr,
            &LiveRpcRequest {
                op: LiveRpcOp::Act,
                op_id: 202,
                idempotency_key: 0xABCD_1234,
                fencing_token: 50,
                deadline_budget_us: 50_000,
                payload: b"settle:5000".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(act_ok.status_code, 0);
    assert!(act_ok.payload.starts_with(b"HNX_ACT_COMMIT:"));

    // Stale zombie replica with fencing_token = 49 (< 50) must be fenced & rejected!
    let act_zombie = cli
        .call_udp(
            &client_udp,
            server_udp_addr,
            &LiveRpcRequest {
                op: LiveRpcOp::Act,
                op_id: 202,
                idempotency_key: 0xABCD_9999,
                fencing_token: 49,
                deadline_budget_us: 50_000,
                payload: b"zombie:write".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(act_zombie.status_code, 1);
    assert_eq!(server_handle.join().unwrap(), 3);

    // 2. Live TCP Carrier Fallback Session (Section 6.2)
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_handle = thread::spawn(move || {
        let mut srv = HnxLiveEndpoint::new(dcid, &session_secret, 2);
        srv.serve_tcp_requests(&tcp_listener, 1).unwrap()
    });

    let mut tcp_stream = TcpStream::connect(tcp_addr).unwrap();
    let mut tcp_cli = HnxLiveEndpoint::new(dcid, &session_secret, 2);
    let badp_resp = tcp_cli
        .call_tcp(
            &mut tcp_stream,
            &LiveRpcRequest {
                op: LiveRpcOp::BadpBatch,
                op_id: 303,
                idempotency_key: 1,
                fencing_token: 1,
                deadline_budget_us: 80_000,
                payload: b"step0->step1->step2".to_vec(),
            },
        )
        .unwrap();
    assert_eq!(badp_resp.status_code, 0);
    assert!(badp_resp.payload.starts_with(b"HNX_BADP_1RTT:"));
    assert_eq!(tcp_handle.join().unwrap(), 1);
}
