#![forbid(unsafe_code)]
//! End-to-End Runnable Walkthrough of a Full HyperII v3.0 Session
//! Run with: `cargo run --example end_to_end_session`

use hyperii_crypto::{DomainContext, HgeiV3, MaheChunkPacket, TreeKesEngine};
use hyperii_hcs::{
    validate_badp_pipeline, verify_ai_human_hitl_gate, PipeRef, PipelineSlot, Tainted,
};
use hyperii_hes::{encode_hes_slice_ptr, HesArenaVerifier, HesStructView};
use hyperii_hnx::{ClassCreditPools, FlipDecision, FlipGatekeeper, HnxShortHeaderV3, TrafficClass};

fn main() {
    println!("================================================================================");
    println!("  HyperII v3.0 — End-to-End Cryptographic, Zero-Copy & AI-Safe Session Demo");
    println!("================================================================================");

    // Step 1: Self-Certifying 256-Bit (32B) HGEI v3 Identities (ADR-002)
    let client_hgei = HgeiV3::from_inception_bytes(b"client:mobile-wallet:genesis");
    let server_hgei = HgeiV3::from_inception_bytes(b"server:acme-order-service:genesis");
    println!(
        "1. [HGEI v3] Client Identity : {}",
        client_hgei.to_bech32m()
    );
    println!(
        "   [HGEI v3] Server Identity : {}",
        server_hgei.to_bech32m()
    );

    // Step 2: Post-Quantum X-Wing + MAHE Per-Chunk Bao Verification (ADR-003 & ADR-302)
    let mut kes = TreeKesEngine::new(&[0x42; 32], 4);
    let pq_flight = vec![0xA5u8; 1600]; // 1.6 KB hybrid PQ flight
    let chunks = MaheChunkPacket::split_flight(1, &pq_flight);
    for chunk in &chunks {
        assert!(chunk.verify_chunk());
    }
    kes.advance_epoch_and_erase_past(1);
    assert!(kes.is_epoch_erased(0));
    println!(
        "2. [MAHE + Tree-KES] Verified {} PQ chunks (Bao root {:02x?}) & erased epoch 0 seed.",
        chunks.len(),
        &chunks[0].flight_merkle_root[..4]
    );

    // Step 3: HNX v3 16-Byte Short Header + 4-Pool CPCP Credit Acquisition (ADR-005, ADR-309, ADR-311)
    let mut cpcp = ClassCreditPools::new_standard();
    let hdr = HnxShortHeaderV3 {
        key_phase: false,
        spin_bit: true,
        pn_byte_len: 4,
        traffic_class: TrafficClass::P1RealtimeRpc,
        path_id: 1,
        key_epoch_lo: 1,
        dcid: 0xCAFE_BABE_0000_0001,
        truncated_pn: 100,
    };
    let mut hdr_wire = [0u8; 16];
    hdr.encode(&mut hdr_wire);
    assert!(cpcp.try_acquire(hdr.traffic_class, 64));
    println!(
        "3. [HNX v3 + CPCP] Encoded 16B Short Header on Path 1 & reserved P1RealtimeRpc credits."
    );

    // Step 4: HES-Aligned v3 Zero-Copy Payload & Monotonic Cursor Verification (ADR-315 & ADR-316)
    let mut arena = vec![0u8; 64];
    arena[0..8].copy_from_slice(&0x03u64.to_le_bytes()); // presence_mask
    arena[8..16].copy_from_slice(&encode_hes_slice_ptr(8, 15).to_le_bytes());
    arena[16..31].copy_from_slice(b"ORD_2026_99812!");
    let view = HesStructView::parse(&arena, 2).unwrap();
    let mut verifier = HesArenaVerifier::new(&arena, 16, 8).unwrap();
    let zero_copy_slice = verifier
        .resolve_forward_slice(8, view.get_u64(1, 8).unwrap())
        .unwrap();
    println!(
        "4. [HES-Aligned v3] Zero-copy slice resolved in O(1): {:?}",
        std::str::from_utf8(zero_copy_slice).unwrap()
    );

    // Step 5: FLIP Monotonic Lease Fencing & BADP Promise Pipelining (ADR-310 & ADR-318)
    let mut flip = FlipGatekeeper::new();
    assert_eq!(
        flip.check_and_fence(0x5001, [0x11; 32], 1),
        FlipDecision::ExecuteFirstTime { fencing_token: 1 }
    );
    let pipeline = vec![
        PipelineSlot {
            slot_id: 0,
            operation_id: 1,
            pipe_refs: vec![],
            estimated_output_bytes: 128,
            abort_on_upstream_error: true,
        },
        PipelineSlot {
            slot_id: 1,
            operation_id: 2,
            pipe_refs: vec![PipeRef {
                src_slot: 0,
                field_tag_path: vec![1],
            }],
            estimated_output_bytes: 256,
            abort_on_upstream_error: true,
        },
    ];
    validate_badp_pipeline(&pipeline).unwrap();
    println!("5. [FLIP + BADP] Monotonic lease fence accepted & 2-step DAG pipeline verified.");

    // Step 6: AI Agent Tainted<T> Sanitization & Dual-Signature HITL Gate (ADR-014)
    let untrusted_mcp_arg = Tainted::new_untrusted("ORD_2026_99812".to_string(), client_hgei);
    let safe_order_id = untrusted_mcp_arg
        .sanitize_with(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .unwrap()
        .into_trusted_sink()
        .unwrap();

    let fido2_sk = [0x99u8; 32];
    let fido2_pk = DomainContext::HrsOpReceipt.derive_public_key(&fido2_sk);
    let msg_id = [0xAAu8; 16];
    let op_id = 7u32;
    let mut hitl_payload = [0u8; 20];
    hitl_payload[0..16].copy_from_slice(&msg_id);
    hitl_payload[16..20].copy_from_slice(&op_id.to_le_bytes());
    let human_sig = DomainContext::HrsOpReceipt.sign_domain(&fido2_sk, &hitl_payload);
    verify_ai_human_hitl_gate(true, &fido2_pk, &msg_id, op_id, Some(&human_sig)).unwrap();
    println!(
        "6. [ADR-014 AI Safety] Sanitized Tainted<String> ({:?}) & verified FIDO2 HITL co-signature!",
        safe_order_id
    );
    println!("================================================================================");
    println!("  ALL 6 PROTOCOL LAYERS EXECUTED & VERIFIED SUCCESSFULLY");
    println!("================================================================================");
}
