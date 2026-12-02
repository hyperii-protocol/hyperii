#![forbid(unsafe_code)]
//! HyperII v3.0 wire transport layer: framing tags, 4-pool CPCP priority queue,
//! X-Wing PQ handshake, AEAD/anti-replay session loop, and real-time pub/sub push.

pub mod opcodes;
pub mod session;

use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::error::AppError;
use crate::models::TelemetrySnapshot;
use crate::transport::opcodes::OP_RPC_RESPONSE;

// Binary WebSocket carrier framing tags on `/hyperii`
pub const TAG_SERVER_HELLO: u8 = 0x01;
pub const TAG_CLIENT_HELLO: u8 = 0x02;
pub const TAG_HANDSHAKE_OK: u8 = 0x03;
pub const TAG_SEALED_FRAME: u8 = 0x10;

/// Unsealed outbound frame queued into one of the 4 strict-priority CPCP pools (`P0..P3`).
pub struct OutboundFrame {
    pub traffic_class: u8,
    pub op_id: u64,
    pub payload: Vec<u8>,
}

/// 4-Pool Class-Partitioned Credit Pool (`CPCP`, `ADR-311`) channel dispatcher.
///
/// Paired with `tokio::select! { biased; P0 > P1 > P2 > P3 }` in [`session`], guarantees
/// P0 Control / P1 Realtime RPC frames preempt P3 50 MiB bulk streams with zero HoL blocking.
#[derive(Clone)]
pub struct PriorityTx {
    pub p0: mpsc::Sender<OutboundFrame>,
    pub p1: mpsc::Sender<OutboundFrame>,
    pub p2: mpsc::Sender<OutboundFrame>,
    pub p3: mpsc::Sender<OutboundFrame>,
}

impl PriorityTx {
    /// Enqueue an outbound frame into its dedicated CPCP priority channel (`0=P0..3=P3`).
    pub async fn send(&self, traffic_class: u8, op_id: u64, payload: Vec<u8>) -> bool {
        let frame = OutboundFrame {
            traffic_class,
            op_id,
            payload,
        };
        match traffic_class {
            0 => self.p0.send(frame).await.is_ok(),
            1 => self.p1.send(frame).await.is_ok(),
            2 => self.p2.send(frame).await.is_ok(),
            _ => self.p3.send(frame).await.is_ok(),
        }
    }

    /// Transmit a successful RPC reply frame over the requested CPCP traffic class.
    pub async fn send_ok(
        &self,
        traffic_class: u8,
        req_id: u32,
        status: u16,
        data: Value,
        flip_deduplicated: bool,
        telemetry: TelemetrySnapshot,
    ) {
        let payload = serde_json::to_vec(&json!({
            "reqId": req_id,
            "ok": true,
            "status": status,
            "data": data,
            "error": Value::Null,
            "flipDeduplicated": flip_deduplicated,
            "telemetry": telemetry,
        }))
        .unwrap_or_default();
        let _ = self.send(traffic_class, OP_RPC_RESPONSE, payload).await;
    }

    /// Transmit a structured canonical HyperII error reply without panicking or leaking internals.
    pub async fn send_err(
        &self,
        traffic_class: u8,
        req_id: u32,
        err: AppError,
        telemetry: TelemetrySnapshot,
    ) {
        let code_hex = err.error_code_hex();
        let mut data = match err.extra {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        data.entry("errorCode".to_string())
            .or_insert_with(|| Value::String(code_hex));

        let payload = serde_json::to_vec(&json!({
            "reqId": req_id,
            "ok": false,
            "status": err.status,
            "data": Value::Object(data),
            "error": err.message,
            "flipDeduplicated": false,
            "telemetry": telemetry,
        }))
        .unwrap_or_default();
        let _ = self.send(traffic_class, OP_RPC_RESPONSE, payload).await;
    }
}
