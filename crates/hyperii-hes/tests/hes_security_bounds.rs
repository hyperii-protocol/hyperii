#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hes` Zero-Copy Wire Bounds & SoA Alignment (`ADR-315..317`)

use hyperii_hes::{
    decode_hes_record, decode_varint, encode_hes_record, encode_hes_slice_ptr, encode_varint,
    verify_soa_column, HesArenaVerifier, HesField, HesStructView, HesV3Error, HesValue,
};

#[test]
fn integration_varint_and_monotonic_cursor_rejects_backward_pointers() {
    for &v in &[0u64, 63, 64, 16_383, 16_384, 1_073_741_823] {
        let mut buf = Vec::new();
        encode_varint(v, &mut buf);
        let (dec, used) = decode_varint(&buf).unwrap();
        assert_eq!(v, dec);
        assert_eq!(buf.len(), used);
    }

    let mut arena = vec![0u8; 64];
    arena[0..8].copy_from_slice(&0x07u64.to_le_bytes());
    let ptr1 = encode_hes_slice_ptr(16, 8); // target [24..32]
    let ptr2 = encode_hes_slice_ptr(4, 8);  // target [20..28] -> backward/overlapping!
    arena[8..16].copy_from_slice(&ptr1.to_le_bytes());
    arena[16..24].copy_from_slice(&ptr2.to_le_bytes());

    let view = HesStructView::parse(&arena, 3).unwrap();
    let mut verifier = HesArenaVerifier::new(&arena, 24, 8).unwrap();
    let _s1 = verifier
        .resolve_forward_slice(8, view.get_u64(1, 8).unwrap())
        .unwrap();
    assert_eq!(
        verifier.resolve_forward_slice(16, view.get_u64(2, 16).unwrap()),
        Err(HesV3Error::BackwardOrOverlappingAlias {
            target_start: 20,
            high_water_mark: 32
        })
    );
}

#[test]
fn integration_hes_compact_projection_and_soa_alignment() {
    let fields = vec![
        HesField {
            tag: 1,
            value: HesValue::U64(999),
        },
        HesField {
            tag: 2,
            value: HesValue::Bytes(b"HyperII".to_vec()),
        },
    ];
    let encoded = encode_hes_record(&fields, true).unwrap();
    let projected = decode_hes_record(&encoded, Some(1 << 1)).unwrap();
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].tag, 1);

    let soa_buf = vec![0u8; 256];
    let (col_slice, next_aligned) = verify_soa_column(&soa_buf, 0, 0, 64, 16, 4).unwrap();
    assert_eq!(col_slice.len(), 64);
    assert_eq!(next_aligned, 128);
}
