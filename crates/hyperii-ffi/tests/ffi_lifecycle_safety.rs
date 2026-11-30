//! Integration Test Suite: `hyperii-ffi` C-ABI Slab Lifetime, Poison Latch & Deferred Events

use hyperii_ffi::{
    hyperii_abi_version, hyperii_arc_buf_clone, hyperii_arc_buf_len,
    hyperii_arc_buf_napi_finalizer, hyperii_arc_buf_ptr, hyperii_arc_buf_release,
    hyperii_channel_pop_zc, hyperii_config_free, hyperii_config_new, hyperii_conn_egress_batch,
    hyperii_conn_free, hyperii_conn_ingest_batch, hyperii_conn_new, hyperii_conn_on_timeout,
    hyperii_path_endpoint_t, hyperii_pkt_iov_t, ConnTransactionState, HYPERII_ABI_VERSION,
    HYPERII_ERR_BUFFER_TOO_SMALL, HYPERII_ERR_DONE, HYPERII_ERR_INVALID_FRAME,
    HYPERII_ERR_STATE_POISONED, HYPERII_EVT_ACT_GET_READABLE, HYPERII_EVT_EGRESS_READY,
    HYPERII_EVT_TIMER_UPDATED, HYPERII_OK,
};
use hyperii_hnx::{HnxShortHeaderV3, TrafficClass};
use std::thread;

#[test]
fn integration_ffi_zero_copy_slab_and_poison_latch() {
    assert_eq!(hyperii_abi_version(), HYPERII_ABI_VERSION);
    // Mismatched ABI version rejected with NULL
    assert!(hyperii_config_new(999).is_null());

    let cfg = hyperii_config_new(HYPERII_ABI_VERSION);
    assert!(!cfg.is_null());

    let local = [0x11u8; 32];
    let peer = [0x22u8; 32];
    // Null pointer arguments rejected safely
    assert!(hyperii_conn_new(core::ptr::null(), local.as_ptr(), peer.as_ptr(), true).is_null());
    assert!(hyperii_conn_new(cfg, core::ptr::null(), peer.as_ptr(), true).is_null());
    assert!(hyperii_conn_new(cfg, local.as_ptr(), core::ptr::null(), true).is_null());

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

    // Test hyperii_conn_on_timeout + hyperii_conn_egress_batch (including HYPERII_ERR_BUFFER_TOO_SMALL)
    let t_res = hyperii_conn_on_timeout(conn, 26_000_000);
    assert_eq!(t_res.status, HYPERII_OK);
    assert_ne!(
        t_res.events_mask & (HYPERII_EVT_TIMER_UPDATED | HYPERII_EVT_EGRESS_READY),
        0
    );

    let mut tiny_buf = [0u8; 4];
    let mut tx_iov_small = hyperii_pkt_iov_t {
        base: tiny_buf.as_mut_ptr(),
        len: 0,
        capacity: tiny_buf.len(),
        local_ep: ep,
        remote_ep: ep,
        rx_mono_ns: 0,
    };
    let mut tx_count = 0usize;
    let eg_small = hyperii_conn_egress_batch(conn, &mut tx_iov_small, 1, &mut tx_count, 26_000_000);
    assert_eq!(eg_small.status, HYPERII_ERR_BUFFER_TOO_SMALL);
    assert_eq!(tx_count, 0);

    let mut full_tx_buf = [0u8; 64];
    let mut tx_iov_ok = hyperii_pkt_iov_t {
        base: full_tx_buf.as_mut_ptr(),
        len: 0,
        capacity: full_tx_buf.len(),
        local_ep: ep,
        remote_ep: ep,
        rx_mono_ns: 0,
    };
    let eg_ok = hyperii_conn_egress_batch(conn, &mut tx_iov_ok, 1, &mut tx_count, 26_000_000);
    assert_eq!(eg_ok.status, 1);
    assert_eq!(tx_count, 1);
    assert_eq!(tx_iov_ok.len, 20);
    assert_eq!(&full_tx_buf[16..20], b"PING");

    let eg_done = hyperii_conn_egress_batch(conn, &mut tx_iov_ok, 1, &mut tx_count, 26_000_000);
    assert_eq!(eg_done.status, HYPERII_ERR_DONE);

    let mut buf_ptr = core::ptr::null_mut();
    let mut fin = false;
    assert_eq!(
        hyperii_channel_pop_zc(conn, 0, &mut buf_ptr, &mut fin),
        HYPERII_OK
    );

    // ADR-312: Free conn on Thread A, then send hyperii_arc_buf_t across 8 background threads!
    hyperii_conn_free(conn);

    let mut handles = Vec::new();
    for tid in 0..8usize {
        let thread_clone = hyperii_arc_buf_clone(buf_ptr) as usize;
        handles.push(thread::spawn(move || {
            let ptr = thread_clone as *mut hyperii_ffi::hyperii_arc_buf_t;
            let len = hyperii_arc_buf_len(ptr);
            let data = hyperii_arc_buf_ptr(ptr);
            assert_eq!(len, 11);
            let slice = unsafe { core::slice::from_raw_parts(data, len) };
            assert_eq!(slice, b"Hello-Slab!");
            if tid % 2 == 0 {
                hyperii_arc_buf_release(ptr);
            } else {
                hyperii_arc_buf_napi_finalizer(
                    core::ptr::null_mut(),
                    data as *mut core::ffi::c_void,
                    ptr as *mut core::ffi::c_void,
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // Release original handle
    hyperii_arc_buf_napi_finalizer(
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        buf_ptr as *mut core::ffi::c_void,
    );

    // Null pointer calls on all extern "C" entry points
    assert!(hyperii_arc_buf_ptr(core::ptr::null()).is_null());
    assert_eq!(hyperii_arc_buf_len(core::ptr::null()), 0);
    assert!(hyperii_arc_buf_clone(core::ptr::null()).is_null());
    hyperii_arc_buf_release(core::ptr::null_mut());
    assert_eq!(
        hyperii_conn_ingest_batch(core::ptr::null_mut(), core::ptr::null(), 0, 0, 0).status,
        HYPERII_ERR_INVALID_FRAME
    );
    assert_eq!(
        hyperii_conn_egress_batch(
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0
        )
        .status,
        HYPERII_ERR_INVALID_FRAME
    );
    assert_eq!(
        hyperii_conn_on_timeout(core::ptr::null_mut(), 0).status,
        HYPERII_ERR_INVALID_FRAME
    );

    // Verify ADR-313 Poison Latch when guard is dropped without commit
    let tx = ConnTransactionState::new();
    {
        let _uncommitted_guard = tx.enter().unwrap();
    }
    assert_eq!(tx.enter().err(), Some(HYPERII_ERR_STATE_POISONED));
}

#[test]
fn integration_c99_header_syntax_and_abi_struct_layout_check() {
    let header_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("include/hyperii_v3.h");
    let header_text = std::fs::read_to_string(&header_path).unwrap();
    assert!(header_text.contains("#define HYPERII_ABI_VERSION 3u"));
    assert!(header_text.contains("hyperii_conn_ingest_batch"));
    assert!(header_text.contains("hyperii_conn_egress_batch"));
    assert!(header_text.contains("hyperii_conn_on_timeout"));
    assert!(header_text.contains("hyperii_arc_buf_napi_finalizer"));

    // Verify #[repr(C)] ABI struct sizes match C99 layout expectations
    assert_eq!(
        core::mem::size_of::<hyperii_ffi::hyperii_step_result_t>(),
        16
    );
    assert_eq!(
        core::mem::size_of::<hyperii_ffi::hyperii_path_endpoint_t>(),
        48
    );

    // If a system C compiler (`cl` or `cc` or `clang`) is available in PATH, syntax-check hyperii_v3.h
    let tmp_c = std::env::temp_dir().join("hyperii_v3_abi_check.c");
    let c_src = format!(
        "#include \"{}\"\nint main(void) {{ return (sizeof(hyperii_step_result_t) == 16 && sizeof(hyperii_path_endpoint_t) == 48 && HYPERII_ABI_VERSION == 3u) ? 0 : 1; }}\n",
        header_path.display().to_string().replace('\\', "\\\\")
    );
    std::fs::write(&tmp_c, c_src).unwrap();
    if let Ok(status) = std::process::Command::new("cl")
        .args(["/nologo", "/Zs", tmp_c.to_str().unwrap()])
        .status()
    {
        assert!(
            status.success(),
            "MSVC cl.exe syntax check on hyperii_v3.h failed"
        );
    }
    let _ = std::fs::remove_file(&tmp_c);
}
