#![forbid(unsafe_code)]
//! Health probes, newsroom analytics, `.hcs` opcode manifest, and Prometheus security telemetry endpoints.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use serde_json::{json, Value};

use crate::db::{query_health, stats_repo};
use crate::error::AppError;
use crate::state::AppState;
use crate::transport::opcodes::OPCODE_MANIFEST_JSON;

/// Build the canonical `HealthResponse` JSON object shared by `OP_HEALTH_GET` and `GET /api/hyperii/health`.
pub async fn build_health_payload(state: &AppState) -> Value {
    let active_ws_clients = state.telemetry.active_sessions.load(Ordering::Relaxed);
    let db_status = match query_health(&state.pool).await {
        Ok((post_count, published_post_count)) => json!({
            "connected": true,
            "postCount": post_count,
            "publishedPostCount": published_post_count
        }),
        Err(err) => json!({
            "connected": false,
            "postCount": 0,
            "publishedPostCount": 0,
            "error": err
        }),
    };

    json!({
        "ok": db_status.get("connected").and_then(Value::as_bool).unwrap_or(false),
        "service": "standarddispatch-hyperii-backend",
        "version": "3.0.0",
        "protocol": "HyperII v3.0 (X-Wing + ChaCha20-Poly1305 + HES-Aligned + CPCP + FLIP + HCapTokenV3/CCBF + Tainted<T>/HITL)",
        "serverHgei": state.server_hgei,
        "contractSchemaId": state.contract_schema_id_hex,
        "database": db_status,
        "activeWsClients": active_ws_clients,
        "timestamp": Utc::now().to_rfc3339()
    })
}

/// `OP_HEALTH_GET (1)` (P0 Control): High-priority health & database check.
pub async fn handle_health_rpc(state: &AppState) -> Result<(u16, Value), AppError> {
    Ok((200, build_health_payload(state).await))
}

/// `OP_ROUTES_MANIFEST (2)`: Return the machine-parseable `.hcs` contract & opcode manifest.
pub async fn handle_routes_manifest_rpc(state: &AppState) -> Result<(u16, Value), AppError> {
    let manifest: Value =
        serde_json::from_str(OPCODE_MANIFEST_JSON).unwrap_or_else(|_| json!({}));
    Ok((
        200,
        json!({
            "ok": true,
            "serverHgei": state.server_hgei,
            "contractSchemaId": state.contract_schema_id_hex,
            "manifest": manifest
        }),
    ))
}

/// `OP_STATS_OVERVIEW (18)`: Editorial analytics overview from PostgreSQL + live active sessions.
pub async fn handle_stats_overview(state: &AppState) -> Result<(u16, Value), AppError> {
    let active = state.telemetry.active_sessions.load(Ordering::Relaxed);
    let stats = stats_repo::get_analytics_overview(&state.pool, active).await?;
    Ok((200, json!({ "ok": true, "stats": stats })))
}

/// HTTP `GET /api/hyperii/health` — Docker & startup script readiness endpoint.
pub async fn http_health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let payload = build_health_payload(&state).await;
    let status = if payload.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(payload))
}

/// HTTP `GET /api/hyperii/telemetry` — Live JSON snapshot of all HyperII security & transport counters.
pub async fn http_telemetry(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.snapshot())
}

/// HTTP `GET /api/routes` — Machine-parseable HyperII v3.0 opcode & `.hcs` contract manifest.
pub async fn http_routes_manifest() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        OPCODE_MANIFEST_JSON,
    )
}

/// HTTP `GET /metrics/security` — Prometheus/OpenMetrics security defense counters for Netdata/scraping.
pub async fn http_metrics_security(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let s = state.snapshot();
    let body = format!(
        "# HELP hyperii_aead_tag_fail_total Frames dropped due to AEAD authentication or plaintext injection\n\
         # TYPE hyperii_aead_tag_fail_total counter\n\
         hyperii_aead_tag_fail_total {}\n\
         # HELP hyperii_replay_dropped_total Duplicate/stale packet replays dropped by 64-packet anti-replay window\n\
         # TYPE hyperii_replay_dropped_total counter\n\
         hyperii_replay_dropped_total {}\n\
         # HELP hyperii_flip_deduplicated_total Retried state-changing RPCs coalesced by FLIP idempotency\n\
         # TYPE hyperii_flip_deduplicated_total counter\n\
         hyperii_flip_deduplicated_total {}\n\
         # HELP hyperii_hcap_rejected_total Unauthorized, tampered, misbound, or CCBF-revoked HCapTokenV3 calls blocked\n\
         # TYPE hyperii_hcap_rejected_total counter\n\
         hyperii_hcap_rejected_total {}\n\
         # HELP hyperii_taint_blocked_total Unsanitized Tainted<T> AI submissions blocked with 0x05 TaintPolicyViolation\n\
         # TYPE hyperii_taint_blocked_total counter\n\
         hyperii_taint_blocked_total {}\n\
         # HELP hyperii_hitl_blocked_total Destructive @ai_tool calls blocked with 0x04 HumanApprovalRequired\n\
         # TYPE hyperii_hitl_blocked_total counter\n\
         hyperii_hitl_blocked_total {}\n\
         # HELP hyperii_active_sessions Currently active authenticated X-Wing HyperII sessions\n\
         # TYPE hyperii_active_sessions gauge\n\
         hyperii_active_sessions {}\n\
         # HELP hyperii_frames_sealed_total Total ChaCha20-Poly1305 frames sealed by server\n\
         # TYPE hyperii_frames_sealed_total counter\n\
         hyperii_frames_sealed_total {}\n\
         # HELP hyperii_frames_opened_total Total ChaCha20-Poly1305 frames authenticated by server\n\
         # TYPE hyperii_frames_opened_total counter\n\
         hyperii_frames_opened_total {}\n",
        s.aead_tag_fail,
        s.replay_dropped,
        s.flip_deduplicated,
        s.hcap_rejected,
        s.taint_blocked,
        s.hitl_blocked,
        s.active_sessions,
        s.total_frames_sealed,
        s.total_frames_opened,
    );

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}
