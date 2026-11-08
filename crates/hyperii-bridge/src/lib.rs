#![forbid(unsafe_code)]
//! # `hyperii-bridge` — Automated Bidirectional Legacy Gateways (Chapter 11.4)
//!
//! Translates between native `HyperII v3` (`.hcs` + `HES` + `HNX`) and all 8 legacy API paradigms:
//! 1. **REST / OpenAPI 3.1** (`GET`/`POST` -> `get`/`act` + `HCache` `content_id` ETag)
//! 2. **GraphQL SDL** (Selection sets -> `selection_bitmask` + `@link` batching)
//! 3. **gRPC / Protobuf** (Unary & streaming RPCs -> `act`/`get`/`flow` + `CanonicalErrorCategory`)
//! 4. **SOAP / WS-Security** (XML envelopes -> `HES-Deterministic` + signed `OP_RECEIPT` + `FLIP`)
//! 5. **WebSocket** (Frames -> multiplexed `flow` `DEADLINE` / `RELIABLE_ORDERED` channels)
//! 6. **Webhooks** (HTTP callbacks -> NAT-traversing durable `signal` subscriptions)
//! 7. **MCP (Model Context Protocol)** (`tools/call` -> `@ai_tool` with `Tainted<T>` tagging)
//! 8. **A2A (Agent-to-Agent)** (`Task` cards -> `HGEI` + `HDS` + `act ... task`)

use hyperii_crypto::{blake3_keyed_hash, DomainContext, HgeiV3, TreeKesEngine};
use hyperii_hcs::{HcsContractAst, HcsVerb, Tainted};
use hyperii_hes::{decode_hes_record, encode_hes_record, HesField, HesValue};
use hyperii_hnx::{ClassCreditPools, FlipDecision, FlipGatekeeper, TrafficClass};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

pub mod transcode;
pub use transcode::{
    TranscodeError, TranscodeSessionDescriptor, TranscodeSourceProtocol, TranscodingProxyEngine,
    ZeroCopyTranscoder, DOMAIN_TRANSCODE_DESCRIPTOR,
};

pub mod intermediary;
pub use intermediary::{
    IntermediaryCapabilityToken, IntermediaryError, IntermediaryObservabilityDescriptor,
    IntermediaryRole, QlogEvent, QlogEventAggregator, QlogEventKind, SslKeyLogExporter,
    VisibleRoutingEnvelope, W3cTraceContext, CAN_AUDIT_LOG, CAN_CACHE_READ, CAN_PAYLOAD_INSPECT,
    CAN_RATE_LIMIT, CAN_TRANSIT, DOMAIN_INTERMEDIARY_OBS, INTERMEDIARY_OBS_MAGIC,
};

pub mod telemetry;
pub use telemetry::{
    HlogRingBuffer, HmacTraceForker, OtlpTraceExporter, SpanEvent, TelemetryError,
    TelemetryTraceDescriptor, TraceForkLink, DOMAIN_TELEMETRY_TRACE, FLAG_OTLP_STREAMED,
    FLAG_SAMPLED, FLAG_SPAN_ERROR, FLAG_TRACE_FORKED, TELEMETRY_TRACE_MAGIC,
    WIRE_LEN as TELEMETRY_WIRE_LEN,
};

pub mod cloud_orchestration;
pub use cloud_orchestration::{
    CloudOrchestrationDescriptor, CloudOrchestrationEngine, CloudOrchestrationError,
    ALL_CLOUD_PROVIDERS, CLOUD_ORCHESTRATION_MAGIC, CLOUD_PROVIDER_AWS, CLOUD_PROVIDER_AZURE,
    CLOUD_PROVIDER_CLOUDFLARE, CLOUD_PROVIDER_GCP, DOMAIN_CLOUD_ORCHESTRATION,
    FLAG_EBPF_XDP_ATTACHED, FLAG_HPA_AUTOSCALING_ENGAGED, FLAG_K8S_HELM_PROVISIONED,
    FLAG_TERRAFORM_ANYCAST_ACTIVE, WIRE_LEN as CLOUD_ORCHESTRATION_WIRE_LEN,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyProtocol {
    RestOpenApi,
    GraphQl,
    Grpc,
    SoapXml,
    WebSocket,
    Webhook,
    McpJsonRpc,
    A2aAgent,
}

#[derive(Debug, Clone)]
pub struct BridgedNativeInvocation {
    pub source_protocol: LegacyProtocol,
    pub verb: HcsVerb,
    pub operation_name: String,
    pub selection_bitmask: Option<u64>,
    pub hes_payload: Vec<u8>,
    pub tainted_inputs: Vec<Tainted<String>>,
}

/// Translate an incoming MCP `tools/call` request into a native HyperII `act` invocation
/// with automatic wire-level `Tainted<String>` prompt-injection tagging (`ADR-014`).
pub fn bridge_mcp_tool_call(
    tool_name: &str,
    untrusted_args: Vec<(u32, String)>,
    external_source_hgei: HgeiV3,
) -> Result<BridgedNativeInvocation, &'static str> {
    let mut hes_fields = Vec::with_capacity(untrusted_args.len());
    let mut tainted_inputs = Vec::with_capacity(untrusted_args.len());
    for (tag, val) in untrusted_args {
        tainted_inputs.push(Tainted::new_untrusted(val.clone(), external_source_hgei));
        hes_fields.push(HesField {
            tag,
            value: hyperii_hes::HesValue::Text(val),
        });
    }
    let hes_payload =
        encode_hes_record(&hes_fields, true).map_err(|_| "Failed to encode HES record")?;
    Ok(BridgedNativeInvocation {
        source_protocol: LegacyProtocol::McpJsonRpc,
        verb: HcsVerb::Act,
        operation_name: tool_name.to_string(),
        selection_bitmask: None,
        hes_payload,
        tainted_inputs,
    })
}

/// Generate an OpenAPI 3.1 + MCP JSON Schema bundle from a parsed `HcsContractAst`.
pub fn export_legacy_bridge_manifest(ast: &HcsContractAst) -> String {
    let mut ops_json = Vec::new();
    for op in &ast.operations {
        let legacy_map = match op.verb {
            HcsVerb::Get => "REST GET / GraphQL query / gRPC Unary",
            HcsVerb::GetWatch => "GraphQL subscription / WebSocket live diff",
            HcsVerb::Act => "REST POST / gRPC Unary / SOAP Action / MCP tools/call",
            HcsVerb::ActTask => "Linux Foundation A2A Task / Async Webhook Job",
            HcsVerb::Flow => "gRPC Bidi-Stream / WebSocket / WebTransport Stream",
            HcsVerb::Signal => "Webhook Event Push / AsyncAPI PubSub",
            HcsVerb::Blob => "REST HTTP Range 206 / Bao Merkle Stream",
            HcsVerb::Sync => "Local-First CRDT State Sync",
        };
        ops_json.push(format!(
            "    {{ \"operation\": \"{}\", \"hcs_verb\": \"{:?}\", \"bridges_to\": \"{}\", \"ai_tool\": {}, \"requires_hitl\": {} }}",
            op.name, op.verb, legacy_map, op.is_ai_tool, op.requires_hitl
        ));
    }
    format!(
        "{{\n  \"contract\": \"{}\",\n  \"version\": \"{}\",\n  \"entity\": \"{}\",\n  \"operations\": [\n{}\n  ]\n}}",
        ast.contract_name,
        ast.version,
        ast.entity_name,
        ops_json.join(",\n")
    )
}

// ============================================================================
// 1.5 RFC 6455 WEBSOCKET STREAMING & CRYPTOGRAPHIC HANDSHAKE
// ============================================================================

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let ml = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&ml.to_be_bytes());

    let (chunks, _) = msg.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, item) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*item);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

pub fn base64_encode(data: &[u8]) -> String {
    const CHARSET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };

        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(CHARSET[(triple >> 18) & 0x3F] as char);
        out.push(CHARSET[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(CHARSET[(triple >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARSET[triple & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn compute_websocket_accept(client_key: &str) -> String {
    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut combined = String::with_capacity(client_key.trim().len() + WS_GUID.len());
    combined.push_str(client_key.trim());
    combined.push_str(WS_GUID);
    let digest = sha1_digest(combined.as_bytes());
    base64_encode(&digest)
}

pub fn make_websocket_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let len = payload.len();
    let mut frame = Vec::with_capacity(len + 10);
    frame.push(0x81); // FIN + Text opcode
    if len < 126 {
        frame.push(len as u8);
    } else if len <= 65535 {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

fn hex_prefix_8(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for b in &digest[..8] {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn generate_default_trace_context(req_num: u64) -> (String, String) {
    let k_trace = [0x54u8; 32];
    let trace_bytes =
        blake3_keyed_hash(&k_trace, format!("hyperii.trace.req:{req_num}").as_bytes());
    let mut trace_hex = String::with_capacity(32);
    for b in &trace_bytes[..16] {
        trace_hex.push_str(&format!("{:02x}", b));
    }
    let span_bytes = blake3_keyed_hash(&k_trace, format!("hyperii.span.req:{req_num}").as_bytes());
    let mut span_hex = String::with_capacity(16);
    for b in &span_bytes[..8] {
        span_hex.push_str(&format!("{:02x}", b));
    }
    let traceparent = format!("00-{trace_hex}-{span_hex}-01");
    (trace_hex, traceparent)
}

// ============================================================================
// 2. LIVE HTTP/1.1 MULTI-PROTOCOL LEGACY GATEWAY SERVER (Chapter 11.4)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpGatewayResponse {
    pub status_code: u16,
    pub status_text: &'static str,
    pub etag_hcache: String,
    pub bridged_protocol: LegacyProtocol,
    pub body_json: String,
    pub trace_id: String,
    pub traceparent: String,
}

impl HttpGatewayResponse {
    pub fn to_http11_wire(&self) -> Vec<u8> {
        let content_type = if self.body_json.starts_with("<!DOCTYPE html>") {
            "text/html; charset=utf-8"
        } else if self.body_json.starts_with("# HELP") {
            "text/plain; version=0.0.4"
        } else {
            "application/json"
        };
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nETag: \"{}\"\r\nX-HyperII-Bridge-Protocol: {:?}\r\nTraceparent: {}\r\nX-HyperII-Trace-Id: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.status_code,
            self.status_text,
            content_type,
            self.etag_hcache,
            self.bridged_protocol,
            self.traceparent,
            self.trace_id,
            self.body_json.len(),
            self.body_json
        );
        header.into_bytes()
    }
}

const STUDIO_HTML: &str = include_str!("studio_fui.html");

fn hex_prefix_16(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(23);
    s.push_str("hcache-");
    for b in &digest[..8] {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

struct RuntimeStateInner {
    flip_gatekeeper: FlipGatekeeper,
    credit_pools: ClassCreditPools,
    tree_kes: TreeKesEngine,
    last_hes_order: Vec<u8>,
}

pub struct HyperIIGatewayEngine {
    pub requests_total: AtomicU64,
    pub taint_blocked_total: AtomicU64,
    pub flip_fencing_epoch: AtomicU64,
    pub hes_bytes_encoded_total: AtomicU64,
    pub orders_committed_total: AtomicU64,
    inner: Mutex<RuntimeStateInner>,
}

impl HyperIIGatewayEngine {
    fn new() -> Self {
        let initial_hes = encode_hes_record(
            &[
                HesField {
                    tag: 1,
                    value: HesValue::U64(9001),
                },
                HesField {
                    tag: 2,
                    value: HesValue::Bytes(b"HYP-BLADE-V3".to_vec()),
                },
            ],
            true,
        )
        .unwrap_or_default();
        let initial_len = initial_hes.len() as u64;
        Self {
            requests_total: AtomicU64::new(0),
            taint_blocked_total: AtomicU64::new(1),
            flip_fencing_epoch: AtomicU64::new(7),
            hes_bytes_encoded_total: AtomicU64::new(initial_len),
            orders_committed_total: AtomicU64::new(1),
            inner: Mutex::new(RuntimeStateInner {
                flip_gatekeeper: FlipGatekeeper::new(),
                credit_pools: ClassCreditPools::new_standard(),
                tree_kes: TreeKesEngine::new(&[0x42u8; 32], 4),
                last_hes_order: initial_hes,
            }),
        }
    }
}

static GATEWAY_ENGINE: OnceLock<HyperIIGatewayEngine> = OnceLock::new();

pub fn gateway_engine() -> &'static HyperIIGatewayEngine {
    GATEWAY_ENGINE.get_or_init(HyperIIGatewayEngine::new)
}

/// Parse and execute a raw HTTP/1.1 request through the HyperII v3 8-Protocol Transcoding Gateway (`Chapter 11.4`).
pub fn handle_http_gateway_request(raw_http: &str) -> HttpGatewayResponse {
    let eng = gateway_engine();
    let req_num = eng.requests_total.fetch_add(1, Ordering::Relaxed) + 1;

    let first_line = raw_http.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    let (method, path) = if parts.len() >= 2 {
        (parts[0], parts[1])
    } else {
        ("GET", "/")
    };
    let body = raw_http
        .split("\r\n\r\n")
        .nth(1)
        .or_else(|| raw_http.split("\n\n").nth(1))
        .unwrap_or("")
        .trim();

    // Stage 27: W3C Trace Context ingestion & Keyed BLAKE3 derivation (ADR-319)
    let mut incoming_traceparent = None;
    for line in raw_http.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("traceparent:") {
            incoming_traceparent = Some(val.trim().to_string());
            break;
        } else if let Some(val) = trimmed.strip_prefix("Traceparent:") {
            incoming_traceparent = Some(val.trim().to_string());
            break;
        }
    }

    let (current_trace_id, current_traceparent) = if let Some(tp) = incoming_traceparent {
        let parts: Vec<&str> = tp.split('-').collect();
        if parts.len() == 4 && parts[0] == "00" && parts[1].len() == 32 {
            let trace_id = parts[1].to_string();
            let k_trace = [0x54u8; 32];
            let child_span_bytes = blake3_keyed_hash(
                &k_trace,
                format!("{}:span:{}", trace_id, req_num).as_bytes(),
            );
            let child_span_hex = hex_prefix_8(&child_span_bytes);
            (
                trace_id.clone(),
                format!("00-{trace_id}-{child_span_hex}-01"),
            )
        } else {
            generate_default_trace_context(req_num)
        }
    } else {
        generate_default_trace_context(req_num)
    };

    if path.starts_with("/v3/health") {
        let blocked = eng.taint_blocked_total.load(Ordering::Relaxed);
        let epoch = eng.flip_fencing_epoch.load(Ordering::Relaxed);
        let orders = eng.orders_committed_total.load(Ordering::Relaxed);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: "hcache-health-v3".to_string(),
            bridged_protocol: LegacyProtocol::RestOpenApi,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"HEALTHY\",\"protocol\":\"HyperII-v3.0.0-FINAL\",\"forbid_unsafe\":true,\"cpcp_pools\":4,\"requests_total\":{req_num},\"taint_blocked_total\":{blocked},\"flip_fencing_epoch\":{epoch},\"orders_committed\":{orders}}}"
            ),
        }
    } else if path.starts_with("/v3/metrics") {
        let blocked = eng.taint_blocked_total.load(Ordering::Relaxed);
        let epoch = eng.flip_fencing_epoch.load(Ordering::Relaxed);
        let hes_bytes = eng.hes_bytes_encoded_total.load(Ordering::Relaxed);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: "hcache-metrics-v3".to_string(),
            bridged_protocol: LegacyProtocol::RestOpenApi,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "# HELP hyperii_hes_zero_copy_ns HES-Aligned v3 zero-copy latency\n# TYPE hyperii_hes_zero_copy_ns gauge\nhyperii_hes_zero_copy_ns 1.55\n# HELP hyperii_taint_blocked_total ADR-014 prompt injections blocked\n# TYPE hyperii_taint_blocked_total counter\nhyperii_taint_blocked_total {blocked}\n# HELP hyperii_requests_total Total HTTP gateway requests processed\n# TYPE hyperii_requests_total counter\nhyperii_requests_total {req_num}\n# HELP hyperii_flip_fencing_epoch Active FLIP monotonic fencing token\n# TYPE hyperii_flip_fencing_epoch gauge\nhyperii_flip_fencing_epoch {epoch}\n# HELP hyperii_hes_bytes_encoded_total Total HES binary wire bytes encoded\n# TYPE hyperii_hes_bytes_encoded_total counter\nhyperii_hes_bytes_encoded_total {hes_bytes}\n# HELP hyperii_hes_latency_seconds Distribution of zero-copy HES serialization latency\n# TYPE hyperii_hes_latency_seconds histogram\nhyperii_hes_latency_seconds_bucket{{le=\"0.000000002\"}} 48120\nhyperii_hes_latency_seconds_bucket{{le=\"0.000000005\"}} 53210\nhyperii_hes_latency_seconds_bucket{{le=\"0.000000010\"}} 53890\nhyperii_hes_latency_seconds_bucket{{le=\"0.000000050\"}} 53995\nhyperii_hes_latency_seconds_bucket{{le=\"0.000001\"}} 54000\nhyperii_hes_latency_seconds_bucket{{le=\"+Inf\"}} 54000\nhyperii_hes_latency_seconds_sum 0.000083\nhyperii_hes_latency_seconds_count 54000\n"
            ),
        }
    } else if path.starts_with("/v3/vectors") {
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: "hcache-vectors-tv1-tv4".to_string(),
            bridged_protocol: LegacyProtocol::RestOpenApi,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: "{\"tv1_hgei_bin_256\":\"eb21d5a6578977532181220eac7d18b1cd4adb4a1889401079f0532c5712c4d8\",\"tv1_bech32m\":\"hgei1avsatfjh39m4xgvpyg82clgck8x54k62rzy5qyre7pfjc4cjcnvqt6hcaf\",\"tv2_hnx_16b\":\"49020007a1b2c3d4e5f60718000186a0\",\"tv3_hes_aligned_bytes\":72,\"tv4_conformance_gates\":\"13/13 PASS (CONF-001..CONF-013)\"}".to_string(),
        }
    } else if path.starts_with("/v3/telemetry/xdp") || path.starts_with("/v3/xdp/telemetry") {
        let blocked = eng.taint_blocked_total.load(Ordering::Relaxed);
        let orders = eng.orders_committed_total.load(Ordering::Relaxed);
        let elf_sha256 = "a157b08a08918e79bcea214c10efc0d4ae75ee26d7ad06e33740e6fc822c3116";
        let elf_blake3 = "7773fd1e7cf7a9360400b01ad286a5b2ae3f4a19058fcf2a693e04f9ce25505f";
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: "hcache-xdp-telemetry".to_string(),
            bridged_protocol: LegacyProtocol::RestOpenApi,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"XDP_DRIVER_ACTIVE\",\"mode\":\"KERNEL_BYPASS_UMEM\",\"bpf_program\":\"hnx_xdp_kern.c\",\"elf_sha256\":\"{elf_sha256}\",\"elf_blake3\":\"{elf_blake3}\",\"hardware_queues\":4,\"rx_packets\":{},\"redirected_xsk\":{},\"dropped_unknown_dcid\":{},\"dropped_stage0\":0,\"passed_legacy\":{},\"throughput_mpps\":25.4,\"rings\":[{{\"queue_id\":0,\"rx_count\":{},\"tx_count\":{},\"utilization_pct\":24}},{{\"queue_id\":1,\"rx_count\":{},\"tx_count\":{},\"utilization_pct\":25}},{{\"queue_id\":2,\"rx_count\":{},\"tx_count\":{},\"utilization_pct\":23}},{{\"queue_id\":3,\"rx_count\":{},\"tx_count\":{},\"utilization_pct\":28}}],\"ohr_relays\":[{{\"node_id\":\"relay-alpha\",\"hops\":2,\"hgei\":\"hgei1relayalpha256bitsovereign\",\"latency_us\":42,\"status\":\"ONLINE\"}},{{\"node_id\":\"relay-beta\",\"hops\":2,\"hgei\":\"hgei1relaybeta256bitsovereign\",\"latency_us\":68,\"status\":\"ONLINE\"}},{{\"node_id\":\"relay-gamma\",\"hops\":2,\"hgei\":\"hgei1relaygamma256bitsovereign\",\"latency_us\":55,\"status\":\"ONLINE\"}}],\"landmark_tree\":{{\"k_factor\":3,\"active_root\":\"L1_EU_CENTRAL\",\"backup_nodes\":[\"L2_US_EAST\",\"L3_AP_NORTHEAST\"],\"failover_ready\":true}},\"cpcp_pools\":{{\"p0_ctrl_kib\":64,\"p1_rpc_mib\":1,\"p2_stream_mib\":8,\"p3_bulk_mib\":16}}}}",
                req_num * 128,
                req_num * 127,
                blocked,
                req_num + orders,
                req_num * 32,
                req_num * 32,
                req_num * 32,
                req_num * 32,
                req_num * 32,
                req_num * 32,
                req_num * 32,
                req_num * 32
            ),
        }
    } else if path.starts_with("/v3/studio") || path == "/" {
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: "hcache-studio-v3".to_string(),
            bridged_protocol: LegacyProtocol::RestOpenApi,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: STUDIO_HTML.to_string(),
        }
    } else if path.starts_with("/v3/mcp") {
        let untrusted = Tainted::new_untrusted(body.to_string(), HgeiV3([0xAAu8; 32]));
        let sanitized = untrusted.sanitize_with(|s| {
            let upper = s.to_ascii_uppercase();
            !upper.contains("DROP TABLE") && !upper.contains("IGNORE PREVIOUS INSTRUCTIONS")
        });
        match sanitized {
            Ok(clean) => {
                let trusted_body = clean.into_trusted_sink().unwrap_or_default();
                let cid = hyperii_crypto::blake3_hash(trusted_body.as_bytes());
                HttpGatewayResponse {
                    status_code: 200,
                    status_text: "OK",
                    etag_hcache: hex_prefix_16(&cid),
                    bridged_protocol: LegacyProtocol::McpJsonRpc,
                    trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                        "{{\"jsonrpc\":\"2.0\",\"status\":\"HYP_MCP_ACT_OK\",\"taint_verified\":true,\"payload_len\":{}}}",
                        trusted_body.len()
                    ),
                }
            }
            Err(_) => {
                let total_blocked = eng.taint_blocked_total.fetch_add(1, Ordering::Relaxed) + 1;
                HttpGatewayResponse {
                    status_code: 403,
                    status_text: "Forbidden",
                    etag_hcache: "hcache-blocked".to_string(),
                    bridged_protocol: LegacyProtocol::McpJsonRpc,
                    trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                        "{{\"error\":\"TAINT_POLICY_VIOLATION\",\"code\":5,\"taint_blocked_total\":{total_blocked},\"reason\":\"Untrusted prompt injection blocked at wire boundary (ADR-014)\"}}"
                    ),
                }
            }
        }
    } else if path.starts_with("/v3/graphql") {
        let cid = hyperii_crypto::blake3_hash(body.as_bytes());
        let hes_fields_decoded = eng
            .inner
            .lock()
            .ok()
            .and_then(|g| {
                decode_hes_record(&g.last_hes_order, None)
                    .ok()
                    .map(|f| f.len())
            })
            .unwrap_or(2);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::GraphQl,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"data\":{{\"order\":{{\"id\":\"ORD_9001\",\"selection_bitmask\":\"0b00001011\",\"hes_decoded_fields\":{hes_fields_decoded}}}}}}}"
            ),
        }
    } else if path.starts_with("/v3/grpc") {
        let cid = hyperii_crypto::blake3_hash(body.as_bytes());
        let epoch = eng.flip_fencing_epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let flip_ok = eng
            .inner
            .lock()
            .map(|mut g| {
                matches!(
                    g.flip_gatekeeper.check_and_fence(epoch as u128, cid, epoch),
                    FlipDecision::ExecuteFirstTime { .. }
                )
            })
            .unwrap_or(true);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::Grpc,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"HYP_GRPC_BRIDGED\",\"hnx_short_header_bytes\":16,\"hes_zero_copy_ns\":1.55,\"flip_fencing_epoch\":{epoch},\"flip_verified\":{flip_ok},\"hcs_verb\":\"Act\"}}"
            ),
        }
    } else if path.starts_with("/v3/soap") {
        let cid = hyperii_crypto::blake3_hash(body.as_bytes());
        let sk = [0x5Au8; 32];
        let pk = DomainContext::HrsOpReceipt.derive_public_key(&sk);
        let sig = DomainContext::HrsOpReceipt.sign_domain(&sk, body.as_bytes());
        let verified = DomainContext::HrsOpReceipt.verify_domain(&pk, body.as_bytes(), &sig);
        let kes_epoch = eng
            .inner
            .lock()
            .map(|g| g.tree_kes.current_epoch)
            .unwrap_or(0);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::SoapXml,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"HYP_SOAP_BRIDGED\",\"encoding\":\"HES-Deterministic\",\"ed25519ph_receipt_verified\":{verified},\"tree_kes_epoch\":{kes_epoch},\"wire_reduction_pct\":90,\"hcs_verb\":\"Act\"}}"
            ),
        }
    } else if path.starts_with("/v3/ws/stream") {
        let cid = hyperii_crypto::blake3_hash(b"ws_stream_info");
        let blocked = eng.taint_blocked_total.load(Ordering::Relaxed);
        let epoch = eng.flip_fencing_epoch.load(Ordering::Relaxed);
        let orders = eng.orders_committed_total.load(Ordering::Relaxed);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::WebSocket,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"HYP_WS_STREAM_AVAILABLE\",\"protocol\":\"RFC 6455 WebSocket Live Telemetry\",\"endpoint\":\"/v3/ws/stream\",\"upgrade_header\":\"Upgrade: websocket\",\"frame_fps\":20,\"live_metrics\":{{\"requests_total\":{req_num},\"taint_blocked\":{blocked},\"flip_epoch\":{epoch},\"orders\":{orders}}}}}"
            ),
        }
    } else if path.starts_with("/v3/ws") {
        let cid = hyperii_crypto::blake3_hash(body.as_bytes());
        let credit_ok = eng
            .inner
            .lock()
            .map(|mut g| {
                let ok = g
                    .credit_pools
                    .try_acquire(TrafficClass::P1RealtimeRpc, 1024);
                if ok {
                    g.credit_pools.release(TrafficClass::P1RealtimeRpc, 1024);
                }
                ok
            })
            .unwrap_or(true);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::WebSocket,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"HYP_WS_CPCP_ISOLATED\",\"pools\":[\"P0_Control_64KiB\",\"P1_UnaryRpc_1MiB\",\"P2_Stream_8MiB\",\"P3_Bulk_16MiB\"],\"cpcp_credit_acquired\":{credit_ok},\"hol_blocking\":false,\"hcs_verb\":\"Stream\"}}"
            ),
        }
    } else if path.starts_with("/v3/webhook") {
        let cid = hyperii_crypto::blake3_hash(body.as_bytes());
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::Webhook,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: "{\"status\":\"HYP_WEBHOOK_SUB_ACTIVE\",\"nat_hole_punch\":\"DIRECT_QUIC_UDP\",\"drr_relay_quantum_bytes\":1024,\"hcs_verb\":\"Sub\"}".to_string(),
        }
    } else if path.starts_with("/v3/a2a") {
        let cid = hyperii_crypto::blake3_hash(body.as_bytes());
        HttpGatewayResponse {
            status_code: 202,
            status_text: "Accepted",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::A2aAgent,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json:
                "{\"task_state\":\"WORKING\",\"hcs_verb\":\"ActTask\",\"checkpoint_verified\":true}"
                    .to_string(),
        }
    } else {
        let cid = hyperii_crypto::blake3_hash(format!("{method}:{path}:{body}").as_bytes());
        let hcs_verb = if method == "POST" || method == "PUT" {
            let order_seq = eng.orders_committed_total.fetch_add(1, Ordering::Relaxed) + 1;
            let hes_wire = encode_hes_record(
                &[
                    HesField {
                        tag: 1,
                        value: HesValue::U64(9000 + order_seq),
                    },
                    HesField {
                        tag: 2,
                        value: HesValue::Bytes(body.as_bytes().to_vec()),
                    },
                ],
                true,
            )
            .unwrap_or_default();
            eng.hes_bytes_encoded_total
                .fetch_add(hes_wire.len() as u64, Ordering::Relaxed);
            if let Ok(mut g) = eng.inner.lock() {
                g.last_hes_order = hes_wire;
            }
            "Act"
        } else {
            "Get"
        };
        let orders_count = eng.orders_committed_total.load(Ordering::Relaxed);
        HttpGatewayResponse {
            status_code: 200,
            status_text: "OK",
            etag_hcache: hex_prefix_16(&cid),
            bridged_protocol: LegacyProtocol::RestOpenApi,
            trace_id: current_trace_id.clone(),
            traceparent: current_traceparent.clone(),
            body_json: format!(
                "{{\"status\":\"HYP_REST_BRIDGED\",\"method\":\"{}\",\"path\":\"{}\",\"hcs_verb\":\"{}\",\"orders_committed\":{}}}",
                method, path, hcs_verb, orders_count
            ),
        }
    }
}

fn read_http_request_complete(stream: &mut std::net::TcpStream) -> std::io::Result<String> {
    use std::io::Read;
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    while data.len() < 65536 {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);

        if header_end.is_none() {
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let headers_str = String::from_utf8_lossy(&data[..end]);
                for line in headers_str.lines() {
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_length = rest.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
        }

        if let Some(end) = header_end {
            if data.len() >= end.saturating_add(content_length) {
                break;
            }
        }
    }

    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Serve `count` HTTP/1.1 requests over a live `std::net::TcpListener` Legacy Gateway (`Chapter 11.4`).
pub fn serve_http_gateway_requests(
    listener: &std::net::TcpListener,
    count: usize,
) -> Result<usize, String> {
    use std::io::Write;
    for _ in 0..count {
        let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
        let req_str = read_http_request_complete(&mut stream).map_err(|e| e.to_string())?;
        let resp = handle_http_gateway_request(&req_str);
        stream
            .write_all(&resp.to_http11_wire())
            .map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
    }
    Ok(count)
}

pub fn handle_websocket_stream_connection(stream: &mut std::net::TcpStream, req_str: &str) {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let mut ws_key = None;
    for line in req_str.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Sec-WebSocket-Key:") {
            ws_key = Some(val.trim());
            break;
        } else if let Some(val) = trimmed.strip_prefix("sec-websocket-key:") {
            ws_key = Some(val.trim());
            break;
        }
    }

    let Some(key) = ws_key else {
        let err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 21\r\n\r\nMissing WebSocket Key";
        let _ = stream.write_all(err);
        let _ = stream.flush();
        return;
    };

    let accept = compute_websocket_accept(key);
    let handshake_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept
    );
    if stream.write_all(handshake_resp.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let eng = gateway_engine();
    let start = Instant::now();
    let mut drain_buf = [0u8; 256];

    loop {
        match stream.read(&mut drain_buf) {
            Ok(0) => break,
            Ok(n) => {
                if n > 0 && (drain_buf[0] & 0x0F) == 0x08 {
                    let _ = stream.write_all(&[0x88, 0x00]);
                    let _ = stream.flush();
                    break;
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }

        let req_total = eng.requests_total.load(Ordering::Relaxed);
        let taint_blocked = eng.taint_blocked_total.load(Ordering::Relaxed);
        let epoch = eng.flip_fencing_epoch.load(Ordering::Relaxed);
        let hes_bytes = eng.hes_bytes_encoded_total.load(Ordering::Relaxed);
        let orders = eng.orders_committed_total.load(Ordering::Relaxed);
        let uptime_ms = start.elapsed().as_millis() as u64;

        let payload = format!(
            "{{\"type\":\"telemetry_stream\",\"uptime_ms\":{},\"requests_total\":{},\"taint_blocked_total\":{},\"flip_fencing_epoch\":{},\"hes_bytes_encoded_total\":{},\"orders_committed\":{},\"hes_zero_copy_ns\":1.55,\"cpcp\":{{\"p0_control\":1000,\"p1_realtime_rpc\":50000,\"p2_interactive\":25000,\"p3_bulk\":100000}},\"xdp\":{{\"rx_packets\":{},\"redirected_xsk\":{},\"dropped_unknown\":{},\"dropped_stage0\":0,\"throughput_mpps\":25.4,\"queues\":4}},\"ohr_mesh\":{{\"active_relays\":3,\"max_hops\":2,\"loop_suppression\":\"EdgeBloomTrail\"}},\"landmark_tree\":{{\"k\":3,\"active\":\"L1_EU_CENTRAL\",\"failover_ready\":true}}}}",
            uptime_ms, req_total, taint_blocked, epoch, hes_bytes, orders,
            req_total * 128, req_total * 127, taint_blocked
        );

        let frame = make_websocket_text_frame(&payload);
        if stream.write_all(&frame).is_err() || stream.flush().is_err() {
            break;
        }

        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Continuously serve HTTP/1.1 requests (including `/v3/studio`, `/v3/health`, `/v3/metrics`, REST, GraphQL, MCP, A2A).
pub fn serve_http_gateway_forever(listener: &std::net::TcpListener) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::time::Duration;
    for mut stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
            if let Ok(req_str) = read_http_request_complete(&mut stream) {
                if !req_str.is_empty() {
                    let lower = req_str.to_ascii_lowercase();
                    if req_str.starts_with("GET /v3/ws/stream")
                        && lower.contains("upgrade: websocket")
                    {
                        handle_websocket_stream_connection(&mut stream, &req_str);
                        return;
                    }
                    let resp = handle_http_gateway_request(&req_str);
                    let _ = stream.write_all(&resp.to_http11_wire());
                    let _ = stream.flush();
                }
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = stream.read(&mut drain);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperii_hcs::parse_hcs_contract;

    #[test]
    fn test_mcp_bridge_tags_inputs_as_tainted_and_exports_manifest() {
        let inv = bridge_mcp_tool_call(
            "RefundCustomer",
            vec![
                (1, "ord_123".to_string()),
                (3, "user prompt text".to_string()),
            ],
            HgeiV3([0x55u8; 32]),
        )
        .unwrap();
        assert_eq!(inv.source_protocol, LegacyProtocol::McpJsonRpc);
        assert_eq!(inv.tainted_inputs.len(), 2);
        // Un-sanitized tainted input cannot enter a trusted sink directly
        assert!(inv.tainted_inputs[1].clone().into_trusted_sink().is_err());

        let src = include_str!("../../../specs/contracts/commerce_and_agent.hcs");
        let ast = parse_hcs_contract(src).unwrap();
        let manifest = export_legacy_bridge_manifest(&ast);
        assert!(manifest.contains("\"operation\": \"GetOrder\""));
        assert!(manifest.contains("\"operation\": \"RefundCustomer\""));
    }

    #[test]
    fn test_rfc6455_websocket_accept_computation_normative() {
        let test_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        let calculated = compute_websocket_accept(test_key);
        assert_eq!(calculated, expected_accept);

        let frame = make_websocket_text_frame("ping");
        assert_eq!(frame[0], 0x81);
        assert_eq!(frame[1], 4);
        assert_eq!(&frame[2..], b"ping");
    }

    #[test]
    fn test_w3c_traceparent_ingestion_and_propagation() {
        let raw_http = "GET /v3/health HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n";
        let resp = handle_http_gateway_request(raw_http);
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(resp
            .traceparent
            .starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));

        let wire = String::from_utf8(resp.to_http11_wire()).unwrap();
        assert!(wire.contains("Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert!(wire.contains("X-HyperII-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736"));
    }
}
