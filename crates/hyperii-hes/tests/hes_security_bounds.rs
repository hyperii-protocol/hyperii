#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hes` Zero-Copy Wire Bounds & SoA Alignment (`ADR-315..317`)

use hyperii_hes::{
    decode_hes_record, decode_hes_text, decode_varint, encode_hes_record, encode_hes_slice_ptr,
    encode_hes_text, encode_varint, verify_soa_column, HesArenaVerifier, HesField, HesProfile,
    HesStructView, HesV3Error, HesValue,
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

    // ADR-315: 256-Byte DAG Pointer-Aliasing Bomb & TraversalBudgetExceeded test
    let mut arena = vec![0u8; 256];
    arena[0..8].copy_from_slice(&0x07u64.to_le_bytes());
    let ptr1 = encode_hes_slice_ptr(16, 8); // target [24..32]
    let ptr2 = encode_hes_slice_ptr(4, 8); // target [20..28] -> backward/overlapping!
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

    // TraversalBudgetExceeded when max_ops == 1 and 2 forward pointers are resolved
    let mut budget_verifier = HesArenaVerifier::new(&arena, 24, 1).unwrap();
    assert!(budget_verifier.resolve_forward_slice(8, ptr1).is_ok());
    let ptr_fwd = encode_hes_slice_ptr(16, 8); // from offset 16 -> target [32..40]
    assert_eq!(
        budget_verifier.resolve_forward_slice(16, ptr_fwd),
        Err(HesV3Error::TraversalBudgetExceeded)
    );
}

#[test]
fn integration_hes_compact_projection_and_soa_alignment() {
    assert_eq!(HesProfile::Compact as u8, 0x01);
    assert_eq!(HesProfile::Aligned as u8, 0x02);
    assert_eq!(HesProfile::Deterministic as u8, 0x03);
    assert_eq!(HesProfile::Text as u8, 0x04);

    let fields = vec![
        HesField {
            tag: 1,
            value: HesValue::U64(999),
        },
        HesField {
            tag: 2,
            value: HesValue::Bytes(b"HyperII".to_vec()),
        },
        HesField {
            tag: 3,
            value: HesValue::Text("HES-Text-v3".to_string()),
        },
    ];
    let encoded = encode_hes_record(&fields, true).unwrap();
    let projected = decode_hes_record(&encoded, Some(1 << 1)).unwrap();
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].tag, 1);

    // Profile 0x04 (HES-Text) round-trip
    let text_form = encode_hes_text(&fields);
    let text_decoded = decode_hes_text(&text_form).unwrap();
    assert_eq!(text_decoded, fields);

    // ADR-317: Exact 0x0040, 0x1F80, 0x2F40 table offsets accepted; 0x0FC0 overlapping and 0x0041 unaligned rejected
    let soa_table = vec![0u8; 0x3F00];
    let (_, next0) = verify_soa_column(&soa_table, 0, 0x0040, 0x0040, 1000, 8).unwrap();
    assert_eq!(next0, 0x1F80);
    let (_, next1) = verify_soa_column(&soa_table, 0, next0, 0x1F80, 1000, 4).unwrap();
    assert_eq!(next1, 0x2F40);
    let (_, next2) = verify_soa_column(&soa_table, 0, next1, 0x2F40, 1000, 4).unwrap();
    assert_eq!(next2, 0x3F00);

    assert_eq!(
        verify_soa_column(&soa_table, 0, 0x1F80, 0x0FC0, 1000, 4),
        Err(HesV3Error::OverlappingSoaColumns {
            prev_end: 0x1F80,
            next_start: 0x0FC0
        })
    );
    assert_eq!(
        verify_soa_column(&soa_table, 0, 0x0040, 0x0041, 1000, 4),
        Err(HesV3Error::UnalignedSimdColumn {
            offset: 0x0041,
            required_align: 64
        })
    );
}

#[test]
fn integration_adr316_truncated_buffers_and_10000_input_fuzz_smoke() {
    // ADR-316: Truncated buffers 0..128 bytes + presence_mask == 0 vs explicit zero value
    for len in 0..16 {
        let short_buf = vec![0u8; len];
        assert!(HesStructView::parse(&short_buf, 2).is_err());
    }
    let mut zero_absent = vec![0u8; 128];
    let v_absent = HesStructView::parse(&zero_absent, 4).unwrap();
    assert_eq!(v_absent.get_u64(1, 8), None);
    assert_eq!(v_absent.get_u32(2, 16), None);

    // Explicit zero with presence_mask bits 1 and 2 set -> returns Some(0)
    zero_absent[0..8].copy_from_slice(&0b0110u64.to_le_bytes());
    let v_present_zero = HesStructView::parse(&zero_absent, 4).unwrap();
    assert_eq!(v_present_zero.get_u64(1, 8), Some(0));
    assert_eq!(v_present_zero.get_u32(2, 16), Some(0));

    // 10,000-input deterministic fuzz smoke test across all parsers (lengths 0..512, 0xFF overflows, invalid UTF-8)
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..10_000usize {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = i % 513;
        let mut buf = vec![0u8; len];
        let mut s = state;
        for b in &mut buf {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = if i % 17 == 0 { 0xFF } else { (s >> 56) as u8 };
        }
        let _ = decode_varint(&buf);
        let _ = decode_hes_record(&buf, None);
        let _ = decode_hes_record(&buf, Some(state));
        if let Ok(utf) = std::str::from_utf8(&buf) {
            let _ = decode_hes_text(utf);
        }
        if let Ok(view) = HesStructView::parse(&buf, ((i % 8) + 1) as u16) {
            let _ = view.get_u64(1, 8);
            let _ = view.get_u32(2, 12);
        }
        if let Ok(mut arena) = HesArenaVerifier::new(&buf, 8, 4) {
            let _ = arena.resolve_forward_slice(0, state);
        }
    }
}
