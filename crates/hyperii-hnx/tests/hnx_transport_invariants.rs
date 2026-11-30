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
    assert_ne!(
        dec.build_epoch_aead_nonce(&[0x11; 12], 0x0001_1234),
        dec.build_aead_nonce(&[0x11; 12], 0x0001_1234)
    );

    // ADR-309: 16-bit (0xFFFF -> 0x10000) and 32-bit (0xFFFF_FFFF -> 0x1_0000_0000) PN wrap-around across Path 0 & Path 1
    let key = [0x61u8; 32];
    let iv = [0x39u8; 12];
    let mut path0 = HnxPathState::new(0);
    path0.record_verified_pn(0xFFFE);
    let hdr_wrap16 = HnxShortHeaderV3 {
        key_phase: false,
        spin_bit: false,
        pn_byte_len: 2,
        traffic_class: TrafficClass::P1RealtimeRpc,
        path_id: 0,
        key_epoch_lo: 1,
        dcid: 0x1122,
        truncated_pn: 0x0005, // full_pn = 0x1_0005 across 16-bit wrap boundary
    };
    let pkt_wrap16 = seal_short_packet(&hdr_wrap16, 0x1_0005, &key, &iv, b"WRAP_16B_OK");
    let (_, rec_pn16, dec16) = open_short_packet(&pkt_wrap16, &mut path0, &key, &iv).unwrap();
    assert_eq!(rec_pn16, 0x1_0005);
    assert_eq!(dec16, b"WRAP_16B_OK");

    let mut path1 = HnxPathState::new(1);
    path1.record_verified_pn(0xFFFF_FFFE);
    let hdr_wrap32 = HnxShortHeaderV3 {
        key_phase: false,
        spin_bit: false,
        pn_byte_len: 4,
        traffic_class: TrafficClass::P2Interactive,
        path_id: 1,
        key_epoch_lo: 1,
        dcid: 0x1122,
        truncated_pn: 0x0000_0003, // full_pn = 0x1_0000_0003 across 32-bit wrap boundary
    };
    let pkt_wrap32 = seal_short_packet(&hdr_wrap32, 0x1_0000_0003, &key, &iv, b"WRAP_32B_OK");
    let (_, rec_pn32, dec32) = open_short_packet(&pkt_wrap32, &mut path1, &key, &iv).unwrap();
    assert_eq!(rec_pn32, 0x1_0000_0003);
    assert_eq!(dec32, b"WRAP_32B_OK");

    // Corrupted datagram is dropped without corrupting path1 session state, and next valid packet succeeds
    let mut corrupted = seal_short_packet(&hdr_wrap32, 0x1_0000_0004, &key, &iv, b"CORRUPT_ME");
    corrupted[20] ^= 0xFF;
    assert!(open_short_packet(&corrupted, &mut path1, &key, &iv).is_err());
    let mut hdr_next = hdr_wrap32;
    hdr_next.truncated_pn = 0x0000_0004;
    let valid_next = seal_short_packet(&hdr_next, 0x1_0000_0004, &key, &iv, b"STILL_ALIVE");
    let (_, rec_next, dec_next) = open_short_packet(&valid_next, &mut path1, &key, &iv).unwrap();
    assert_eq!(rec_next, 0x1_0000_0004);
    assert_eq!(dec_next, b"STILL_ALIVE");

    // ADR-311: Flood P3Bulk with 100 MiB of requests; verify P0Control and P1RealtimeRpc still succeed in O(1)
    let mut pools = ClassCreditPools::new_standard();
    for _ in 0..100 {
        let _ = pools.try_acquire(TrafficClass::P3Bulk, 1_048_576);
    }
    assert!(!pools.try_acquire(TrafficClass::P3Bulk, 1));
    assert!(pools.try_acquire(TrafficClass::P0Control, 1024));
    assert!(pools.try_acquire(TrafficClass::P1RealtimeRpc, 4096));
    pools.release(TrafficClass::P0Control, 1024);

    let micro = ClassCreditPools::new_micro();
    assert_eq!(micro.max_credits.iter().sum::<u64>(), 49_152); // 48 KiB MCU budget
}

#[test]
fn integration_flip_hcache_and_reconnect_jitter() {
    let mut flip = FlipGatekeeper::new();
    let key = 0x9988_7766u128;
    let params = [0xAAu8; 32];
    // 1. Replica A acquires lease (fence = 10)
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::ExecuteFirstTime { fencing_token: 10 }
    );
    // 2. Duplicate retry arrives while in-flight -> CoalesceInFlightLease
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::CoalesceInFlightLease { fencing_token: 10 }
    );
    // 3. Same idempotency_key with different params_digest -> RejectParameterMismatch
    assert_eq!(
        flip.check_and_fence(key, [0xBBu8; 32], 10),
        FlipDecision::RejectParameterMismatch
    );
    // 4. Lease expires, Replica B acquires lease (fence = 11) and commits
    assert!(flip.expire_lease(key));
    assert_eq!(
        flip.check_and_fence(key, params, 11),
        FlipDecision::ExecuteFirstTime { fencing_token: 11 }
    );
    // Late Replica A attempts to commit with stale fence = 10 -> rejected!
    assert!(flip.complete_execution(key, 10, [0x11; 32]).is_err());
    flip.complete_execution(key, 11, [0xEE; 32]).unwrap();
    // Late Replica A check_and_fence (fence = 10) -> RejectStaleZombieFence
    assert_eq!(
        flip.check_and_fence(key, params, 10),
        FlipDecision::RejectStaleZombieFence {
            offered: 10,
            required_min: 11
        }
    );
    assert_eq!(
        flip.check_and_fence(key, params, 11),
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

    // ADR-320: +5s fast peer wall clock rejected while monotonic deadline budget continues unaffected
    let mut env = DualClockEnvelope::new(200_000, 1_005_000);
    assert_eq!(
        env.observe_causal_hlc(1_000_000),
        Err("CLOCK_DRIFT_TOO_LARGE")
    );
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
