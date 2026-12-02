#![forbid(unsafe_code)]
//! StandardDispatch HyperII v3.0 Modular Server Library.
//!
//! Exposes the strongly-typed backend modules for both the production `hyperii-backend`
//! binary and automated integration/security test suites:
//! - [`config`]: Environment-driven runtime & TLS configuration.
//! - [`db`]: PostgreSQL connection pool and relational repositories (`users`, `posts`, `bookmarks`, `stats`).
//! - [`error`]: Canonical HyperII v3.0 error category (`0x01..0x10`) mapping.
//! - [`handlers`]: All 22 HES RPC operation handlers + HTTP diagnostic endpoints.
//! - [`models`]: Shared DTOs, RPC envelopes, and verified client identity.
//! - [`security`]: X-Wing transcript PoP, Holder-of-Key `HCapTokenV3` + `CCBF`, `Tainted<T>` (`0x05`), & HITL (`0x04`).
//! - [`state`]: Synchronized `AppState` & lock-free security telemetry counters.
//! - [`transport`]: 4-pool CPCP writer, X-Wing handshake, AEAD/anti-replay reader, & `.hcs` verifier.

pub mod config;
pub mod db;
pub mod error;
pub mod handlers;
pub mod models;
pub mod security;
pub mod state;
pub mod transport;

use std::sync::Arc;

use axum::http::{HeaderValue, Method};
use axum::routing::get;
use axum::Router;
use tower_http::cors::{Any, CorsLayer};

use crate::handlers::stats::{
    http_health, http_metrics_security, http_routes_manifest, http_telemetry,
};
use crate::state::AppState;
use crate::transport::session::ws_handler;

/// Construct the complete Axum router exposing ONLY the encrypted `/hyperii` binary tunnel
/// and lightweight health/telemetry/manifest endpoints (zero legacy REST CRUD routes).
pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::OPTIONS])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
            axum::http::header::HeaderName::from_static("x-requested-with"),
        ])
        .expose_headers([HeaderValue::from_static("content-type").to_str().unwrap_or("content-type").parse().unwrap()]);

    Router::new()
        .route("/hyperii", get(ws_handler))
        .route("/api/hyperii/health", get(http_health))
        .route("/api/hyperii/telemetry", get(http_telemetry))
        .route("/metrics/security", get(http_metrics_security))
        .route("/api/routes", get(http_routes_manifest))
        .layer(cors)
        .with_state(state)
}
