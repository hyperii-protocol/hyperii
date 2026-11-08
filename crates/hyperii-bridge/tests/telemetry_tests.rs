#![forbid(unsafe_code)]
//! Integration Test Suite: Stage 67 Telemetry & Privacy-Preserving Distributed Tracing (ADR-322, ADR-015)

use hyperii_bridge::telemetry::{
    HlogRingBuffer, HmacTraceForker, OtlpTraceExporter, SpanEvent, TelemetryTraceDescriptor,
    FLAG_OTLP_STREAMED, FLAG_SPAN_ERROR, FLAG_TRACE_FORKED, TELEMETRY_TRACE_MAGIC, WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage67_hmac_trace_forking_and_linkage_audit() {
    let tenant_secret = [0x42u8; 32];
    let forker = HmacTraceForker::new(tenant_secret);

    let parent_trace = [0xAA; 16];
    let hop1_target = HgeiV3([0x10; 32]); // External Payment Provider
    let hop2_target = HgeiV3([0x20; 32]); // External AI Tool Provider

    // 1. Fork trace at hop 1
    let blinded_hop1 = forker.fork_trace_id(&parent_trace, 1, &hop1_target);
    assert_ne!(blinded_hop1, parent_trace);

    // 2. Fork trace at hop 2
    let blinded_hop2 = forker.fork_trace_id(&parent_trace, 2, &hop2_target);
    assert_ne!(blinded_hop2, parent_trace);
    assert_ne!(blinded_hop1, blinded_hop2);

    // 3. Linkage verification
    let link1 = forker.generate_fork_link(&parent_trace, &blinded_hop1, 1);
    assert_eq!(link1.parent_trace_id, parent_trace);
    assert_eq!(link1.blinded_trace_id, blinded_hop1);
    assert_eq!(link1.hop_count, 1);

    let link2 = forker.generate_fork_link(&parent_trace, &blinded_hop2, 2);
    assert_eq!(link2.parent_trace_id, parent_trace);
    assert_eq!(link2.blinded_trace_id, blinded_hop2);
    assert_eq!(link2.hop_count, 2);
}

#[test]
fn integration_stage67_hlog_circular_buffering_and_otlp_batching() {
    let mut hlog = HlogRingBuffer::new(16);

    // Record 20 spans into capacity-16 buffer to test circular eviction
    for i in 0..20 {
        hlog.record_span(SpanEvent {
            span_id: 1000 + i,
            name: format!("op_step_{i}"),
            start_ns: 1_700_000_000_000 + i * 500,
            end_ns: 1_700_000_000_200 + i * 500,
            is_error: i % 5 == 0,
            attributes: vec![("iteration".to_string(), i.to_string())],
        });
    }

    assert_eq!(hlog.total_recorded(), 20);
    assert!(hlog.dropped_count() > 0);

    // Drain batch
    let batch = hlog.drain_batch(16);
    assert!(!batch.is_empty());
    assert!(batch.len() <= 16);

    let service = HgeiV3([0x33; 32]);
    let (json, hash) =
        OtlpTraceExporter::export_otlp_json(&batch, &service, "aabbccddeeff00112233445566778899");
    assert!(json.contains("resourceSpans"));
    assert!(json.contains("hyperii-hlog"));
    assert_ne!(hash, [0u8; 32]);
}

#[test]
fn integration_stage67_telemetry_descriptor_wire_codec_and_tamper_rejection() {
    let auth_key = [0x77u8; 32];
    let service = HgeiV3([0x88; 32]);

    let desc = TelemetryTraceDescriptor::new_signed(
        FLAG_TRACE_FORKED | FLAG_OTLP_STREAMED | FLAG_SPAN_ERROR,
        3,
        1_700_000_999_888,
        [0x11; 16],
        [0x22; 16],
        5555,
        120_000,
        service,
        [0xEE; 32],
        &auth_key,
    );

    let wire = desc.to_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &TELEMETRY_TRACE_MAGIC);

    let decoded =
        TelemetryTraceDescriptor::from_bytes(&wire, &auth_key).expect("Decoded wire matches");
    assert_eq!(decoded.version, 1);
    assert_eq!(
        decoded.flags,
        FLAG_TRACE_FORKED | FLAG_OTLP_STREAMED | FLAG_SPAN_ERROR
    );
    assert_eq!(decoded.hop_count, 3);
    assert_eq!(decoded.span_id, 5555);
    assert_eq!(decoded.duration_ns, 120_000);
    assert_eq!(decoded.service_hgei, service);

    // Tamper checks
    for offset in [0, 4, 5, 6, 8, 16, 32, 48, 56, 64, 96, 128, 175, 176, 207] {
        let mut tampered = wire;
        tampered[offset] ^= 0x01;
        assert!(
            TelemetryTraceDescriptor::from_bytes(&tampered, &auth_key).is_err(),
            "Tampering at offset {offset} must fail verification"
        );
    }
}
