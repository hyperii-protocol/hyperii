//! Integration Test Suite: `hyperii-ffi` C-ABI Slab Lifetime, Poison Latch & Deferred Events

use hyperii_ffi::{
    hyperii_abi_version, hyperii_arc_buf_clone, hyperii_arc_buf_len,
    hyperii_arc_buf_napi_finalizer, hyperii_arc_buf_ptr, hyperii_arc_buf_release,
    hyperii_channel_pop_zc, hyperii_config_free, hyperii_config_new, hyperii_conn_free,
    hyperii_conn_ingest_batch, hyperii_conn_new, hyperii_path_endpoint_t, hyperii_pkt_iov_t,
    ConnTransactionState, HYPERII_ABI_VERSION, HYPERII_ERR_STATE_POISONED,
    HYPERII_EVT_ACT_GET_READABLE, HYPERII_OK,
};
use hyperii_hnx::{HnxShortHeaderV3, TrafficClass};

#[test]
fn integration_ffi_zero_copy_slab_and_poison_latch() {
    assert_eq!(hyperii_abi_version(), HYPERII_ABI_VERSION);
    let cfg = hyperii_config_new(HYPERII_ABI_VERSION);
    assert!(!cfg.is_null());

    let local = [0x11u8; 32];
    let peer = [0x22u8; 32];
    let conn = hyperii_conn_new(cfg, local.as_ptr(), peer.as_ptr(), true);
    assert!(!conn.is_null());
    hyperii_config_free(cfg);

    let hdr = HnxShortHeaderV3 {
        key_phase: false,
        spin_bit: false,
        pn_byte_len: 4,
        traffic_class: TrafficClass::P1RealtimeRpc,
        path_id: 1,
        key_epoch_lo: 1,
        dcid: 12345,
        truncated_pn: 1,
    };
    let mut pkt = vec![0u8; 16 + 11];
    let mut hdr_bytes = [0u8; 16];
    hdr.encode(&mut hdr_bytes);
    pkt[..16].copy_from_slice(&hdr_bytes);
    pkt[16..].copy_from_slice(b"Hello-Slab!");

    let ep = hyperii_path_endpoint_t {
        struct_size: core::mem::size_of::<hyperii_path_endpoint_t>() as u32,
        path_id: 1,
        substrate_type: 1,
        is_reliable_carrier: 0,
        addr_len: 4,
        ecn_codepoint: 0,
        port_or_psm: 4433,
        addr_bytes: [0u8; 32],
    };
    let iov = hyperii_pkt_iov_t {
        base: pkt.as_mut_ptr(),
        len: pkt.len(),
        capacity: pkt.len(),
        local_ep: ep,
        remote_ep: ep,
        rx_mono_ns: 1000,
    };

    let res = hyperii_conn_ingest_batch(conn, &iov, 1, 1000, 1);
    assert_eq!(res.status, 1);
    assert_ne!(res.events_mask & HYPERII_EVT_ACT_GET_READABLE, 0);

    let mut buf_ptr = core::ptr::null_mut();
    let mut fin = false;
    assert_eq!(
        hyperii_channel_pop_zc(conn, 0, &mut buf_ptr, &mut fin),
        HYPERII_OK
    );
    let cloned = hyperii_arc_buf_clone(buf_ptr);
    hyperii_conn_free(conn);

    assert_eq!(hyperii_arc_buf_len(buf_ptr), 11);
    assert!(!hyperii_arc_buf_ptr(buf_ptr).is_null());
    hyperii_arc_buf_release(cloned);
    hyperii_arc_buf_napi_finalizer(
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        buf_ptr as *mut core::ffi::c_void,
    );

    // Verify ADR-313 Poison Latch when guard is dropped without commit
    let tx = ConnTransactionState::new();
    {
        let _uncommitted_guard = tx.enter().unwrap();
    }
    assert_eq!(tx.enter().err(), Some(HYPERII_ERR_STATE_POISONED));
}
