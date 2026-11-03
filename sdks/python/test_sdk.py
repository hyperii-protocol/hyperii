import ctypes
from hyperii_sdk import (
    HYPERII_ABI_VERSION,
    HYPERII_EVT_ACT_GET_READABLE,
    HYPERII_OK,
    HnxShortHeaderV3,
    HyperIINativeLib,
    HyperIIPktIov,
    Tainted,
)


def main() -> None:
    # 1. Verify Golden Vector TV-2 in Python
    hdr = HnxShortHeaderV3(
        key_phase=False,
        spin_bit=False,
        pn_byte_len=4,
        traffic_class=1,
        path_id=2,
        key_epoch_lo=7,
        dcid=0xA1B2C3D4E5F60718,
        truncated_pn=0x000186A0,
    )
    hdr_bytes = hdr.encode()
    assert hdr_bytes.hex() == "49020007a1b2c3d4e5f60718000186a0"

    # 2. Verify Native C-ABI Zero-Copy Slab (hyperii_ffi.dll) & ADR-312 Decoupled Lifetime
    native = HyperIINativeLib()
    assert native.lib.hyperii_abi_version() == HYPERII_ABI_VERSION

    cfg = native.lib.hyperii_config_new(HYPERII_ABI_VERSION)
    assert cfg is not None

    local_hgei = (ctypes.c_uint8 * 32)(*([0x77] * 32))
    peer_hgei = (ctypes.c_uint8 * 32)(*([0x88] * 32))
    conn = native.lib.hyperii_conn_new(cfg, local_hgei, peer_hgei, True)
    assert conn is not None
    native.lib.hyperii_config_free(cfg)

    payload = b"HyperII-Python313-ZeroCopy-Slab-Buffer"
    wire_pkt = hdr_bytes + payload
    buf_arr = (ctypes.c_uint8 * len(wire_pkt)).from_buffer_copy(wire_pkt)
    iov = HyperIIPktIov()
    iov.base = ctypes.cast(buf_arr, ctypes.POINTER(ctypes.c_uint8))
    iov.len = len(wire_pkt)
    iov.capacity = len(wire_pkt)
    iov.rx_mono_ns = 5_000_000

    step = native.lib.hyperii_conn_ingest_batch(conn, ctypes.byref(iov), 1, 5_000_000, 1)
    assert step.status == 1
    assert (step.events_mask & HYPERII_EVT_ACT_GET_READABLE) != 0

    arc_buf = ctypes.c_void_p()
    fin = ctypes.c_bool(False)
    assert native.lib.hyperii_channel_pop_zc(conn, 0, ctypes.byref(arc_buf), ctypes.byref(fin)) == HYPERII_OK
    assert arc_buf.value is not None

    # ADR-312: Destroy connection BEFORE reading/releasing arc_buf!
    native.lib.hyperii_conn_free(conn)

    ptr = native.lib.hyperii_arc_buf_ptr(arc_buf)
    length = native.lib.hyperii_arc_buf_len(arc_buf)
    assert length == len(payload)
    recovered = ctypes.string_at(ptr, length)
    assert recovered == payload

    native.lib.hyperii_arc_buf_release(arc_buf)

    # 3. Verify ADR-014 Tainted[T]
    assert Tainted("ORD_2026_OK").sanitize_strict_id() == "ORD_2026_OK"
    try:
        Tainted("ORD_1; rm -rf /").sanitize_strict_id()
        raise AssertionError("Expected ValueError for tainted input")
    except ValueError:
        pass

    print("[Python 3.13 SDK] PASS: Native hyperii_ffi.dll zero-copy slab, TV-2 & ADR-014 verified.")


if __name__ == "__main__":
    main()
