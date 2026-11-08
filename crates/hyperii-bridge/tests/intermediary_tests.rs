//! Integration Tests for HyperII v3.0 Stage 62: First-Class Intermediary Operations & Deep Observability (`ADR-348`)

#![forbid(unsafe_code)]

use hyperii_bridge::intermediary::{
    IntermediaryCapabilityToken, IntermediaryError, IntermediaryObservabilityDescriptor,
    IntermediaryRole, QlogEvent, QlogEventAggregator, QlogEventKind, SslKeyLogExporter,
    VisibleRoutingEnvelope, W3cTraceContext, CAN_AUDIT_LOG, CAN_CACHE_READ, CAN_RATE_LIMIT,
    CAN_TRANSIT, INTERMEDIARY_OBS_MAGIC, WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage62_intermediary_capability_forwarding_and_hop_limits() {
    let auth_key = [0x33u8; 32];
    let cluster_root = HgeiV3([0x10; 32]);
    let relay_node = HgeiV3([0x20; 32]);
    let destination = HgeiV3([0x30; 32]);

    // 1. Issue capability token to blind relay node
    let caps = CAN_TRANSIT | CAN_AUDIT_LOG;
    let token = IntermediaryCapabilityToken::new_signed(
        cluster_root,
        relay_node,
        IntermediaryRole::BlindRelay,
        caps,
        1_900_000_000,
        &auth_key,
    );

    assert!(token.is_valid(1_700_000_000, &auth_key));
    assert!(token.has_capability(CAN_TRANSIT));
    assert!(!token.has_capability(CAN_CACHE_READ));

    // 2. Create visible routing envelope with hop budget 2
    let payload = b"END_TO_END_ENCRYPTED_APPLICATION_PAYLOAD".to_vec();
    let mut env = VisibleRoutingEnvelope::new(destination, 2, 2, payload.clone(), &auth_key);

    assert_eq!(env.hop_budget, 2);
    assert_eq!(env.target_hgei, destination);
    assert!(env.verify_integrity(&auth_key));

    // Hop 1: Forwarded by Gateway
    assert!(env.transit_hop(&auth_key));
    assert_eq!(env.hop_budget, 1);
    assert!(env.verify_integrity(&auth_key));

    // Hop 2: Forwarded by Relay
    assert!(env.transit_hop(&auth_key));
    assert_eq!(env.hop_budget, 0);
    assert!(env.verify_integrity(&auth_key));

    // Hop 3: Exceeds budget -> rejected
    assert!(!env.transit_hop(&auth_key));
    assert_eq!(env.hop_budget, 0);

    // Inner payload remains intact and uninspected
    assert_eq!(env.encrypted_payload, payload);
}

#[test]
fn integration_stage62_w3c_traceparent_propagation_and_qlog_telemetry() {
    // 1. W3C Trace Context generation and parsing
    let trace_id = [0x88; 16];
    let parent_id = [0x99; 8];
    let ctx = W3cTraceContext {
        version: 0,
        trace_id,
        parent_id,
        trace_flags: 0x01,
    };

    let formatted = ctx.to_traceparent();
    assert_eq!(
        formatted,
        "00-88888888888888888888888888888888-9999999999999999-01"
    );

    let parsed = W3cTraceContext::from_traceparent(&formatted).expect("Valid traceparent parse");
    assert_eq!(parsed, ctx);
    let trace_digest = parsed.compute_digest();

    // 2. Structured Qlog Diagnostic Event Recording
    let mut qlog = QlogEventAggregator::new();
    assert!(qlog.is_empty());
    assert_eq!(qlog.compute_batch_root(), [0u8; 32]);

    qlog.record(QlogEvent {
        timestamp_hlc: 1_700_000_001,
        kind: QlogEventKind::PacketReceived,
        hop_seq: 1,
        details: "Ingress packet received on port 443".to_string(),
    });

    qlog.record(QlogEvent {
        timestamp_hlc: 1_700_000_002,
        kind: QlogEventKind::PacketForwarded,
        hop_seq: 2,
        details: "Packet forwarded to edge gateway".to_string(),
    });

    assert_eq!(qlog.len(), 2);
    let batch_root = qlog.compute_batch_root();
    assert_ne!(batch_root, [0u8; 32]);

    // Determinism test: identical events yield identical batch root
    let mut qlog2 = QlogEventAggregator::new();
    qlog2.record(QlogEvent {
        timestamp_hlc: 1_700_000_001,
        kind: QlogEventKind::PacketReceived,
        hop_seq: 1,
        details: "Ingress packet received on port 443".to_string(),
    });
    qlog2.record(QlogEvent {
        timestamp_hlc: 1_700_000_002,
        kind: QlogEventKind::PacketForwarded,
        hop_seq: 2,
        details: "Packet forwarded to edge gateway".to_string(),
    });
    assert_eq!(batch_root, qlog2.compute_batch_root());
    assert_ne!(trace_digest, batch_root);
}

#[test]
fn integration_stage62_wire_descriptor_and_secret_log_latch() {
    let auth_key = [0x54u8; 32];
    let session_id = [0x11; 32];
    let intermediary = HgeiV3([0x22; 32]);
    let next_hop = HgeiV3([0x33; 32]);
    let role = IntermediaryRole::StatelessLoadBalancer;
    let caps = CAN_TRANSIT | CAN_RATE_LIMIT;
    let hop_seq = 101;
    let inception_hlc = 1_700_000_999;
    let trace_digest = [0xAA; 32];
    let qlog_root = [0xBB; 32];

    let desc = IntermediaryObservabilityDescriptor::new_signed(
        session_id,
        intermediary,
        next_hop,
        role,
        caps,
        hop_seq,
        inception_hlc,
        trace_digest,
        qlog_root,
        &auth_key,
    );

    let wire = desc.to_wire_bytes();
    assert_eq!(wire.len(), WIRE_LEN);
    assert_eq!(&wire[0..4], &INTERMEDIARY_OBS_MAGIC);

    // Decode and verify
    let decoded = IntermediaryObservabilityDescriptor::from_wire_bytes(&wire)
        .expect("Decodes valid wire format");
    assert_eq!(decoded, desc);
    assert!(decoded.verify_mac(&auth_key));

    // Security sweep: bit tampering in session_id
    let mut tampered_sess = wire;
    tampered_sess[10] ^= 0x01;
    let parsed = IntermediaryObservabilityDescriptor::from_wire_bytes(&tampered_sess).unwrap();
    assert!(!parsed.verify_mac(&auth_key));

    // Security sweep: bit tampering in intermediary_hgei
    let mut tampered_hgei = wire;
    tampered_hgei[45] ^= 0x02;
    let parsed_hgei = IntermediaryObservabilityDescriptor::from_wire_bytes(&tampered_hgei).unwrap();
    assert!(!parsed_hgei.verify_mac(&auth_key));

    // Security sweep: bit tampering in auth_mac
    let mut tampered_mac = wire;
    tampered_mac[200] ^= 0xFF;
    let parsed_mac = IntermediaryObservabilityDescriptor::from_wire_bytes(&tampered_mac).unwrap();
    assert!(!parsed_mac.verify_mac(&auth_key));

    // Wire length validation
    let truncated = &wire[0..150];
    assert!(matches!(
        IntermediaryObservabilityDescriptor::from_wire_bytes(truncated),
        Err(IntermediaryError::InvalidWireLength {
            expected: 224,
            found: 150
        })
    ));

    // Wireshark SSLKEYLOGFILE exporter runtime latch verification
    let exporter = SslKeyLogExporter::new();
    let client_random = [0x42u8; 32];
    let secret = [0x99u8; 32];

    // Attempting export when disabled must fail
    assert!(!exporter.is_enabled());
    assert_eq!(
        exporter.export_secret("SERVER_TRAFFIC_SECRET_0", &client_random, &secret),
        Err(IntermediaryError::KeyLogExportDisabled)
    );

    // Enable latch
    exporter.enable();
    assert!(exporter.is_enabled());
    let line = exporter
        .export_secret("SERVER_TRAFFIC_SECRET_0", &client_random, &secret)
        .expect("Valid keylog line");
    assert!(line.starts_with("SERVER_TRAFFIC_SECRET_0 42424242"));
    assert!(line.ends_with("\n"));
}
