#![forbid(unsafe_code)]
//! Domain models, RPC wire envelopes, and telemetry DTOs shared across backend modules.
//!
//! Field names match the exact JSON contract of the StandardDispatch v2.0.0 frontend
//! so 100% of UI components operate identically over HyperII with zero visual changes.

use chrono::{DateTime, Utc};
use hyperii_crypto::HgeiV3;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Public user profile returned by auth & profile endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthUser {
    pub id: i32,
    pub email: String,
    pub full_name: String,
    pub bio: String,
    pub role: String,
}

/// JWT claims signed for session-identity continuity alongside `HCapTokenV3`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtClaims {
    pub id: i32,
    pub email: String,
    pub full_name: String,
    pub bio: String,
    pub role: String,
    pub exp: usize,
}

/// Full editorial story record persisted in PostgreSQL (`posts` table with `JSONB` metadata).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostRecord {
    pub id: i32,
    pub author_id: i32,
    pub title: String,
    pub slug: String,
    pub excerpt: String,
    pub content: String,
    pub category: String,
    pub tags: Vec<String>,
    pub published: bool,
    pub views_count: i32,
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bookmarked: Option<bool>,
}

/// Category rollup entry for the Analytics dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct CategoryStat {
    pub category: String,
    pub count: i64,
    pub views: i64,
}

/// Top-read story summary for the Analytics dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct TopPostStat {
    pub id: i32,
    pub title: String,
    pub slug: String,
    pub category: String,
    pub views_count: i32,
}

/// Editorial analytics overview returned by `OP_STATS_OVERVIEW`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyticsOverview {
    pub total_posts: i64,
    pub published_posts: i64,
    pub draft_posts: i64,
    pub total_views: i64,
    pub total_bookmarks: i64,
    pub total_users: i64,
    pub active_readers_online: u64,
    pub categories: Vec<CategoryStat>,
    pub top_posts: Vec<TopPostStat>,
}

/// Real-time editorial broadcast pushed to all connected clients over encrypted P1 frames.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post: Option<PostRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_clients: Option<u64>,
    pub timestamp: String,
}

/// Point-in-time atomic telemetry snapshot covering all 5 HyperII defense layers.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySnapshot {
    pub aead_tag_fail: u64,
    pub replay_dropped: u64,
    pub flip_deduplicated: u64,
    pub hcap_rejected: u64,
    pub taint_blocked: u64,
    pub hitl_blocked: u64,
    pub active_sessions: u64,
    pub total_frames_sealed: u64,
    pub total_frames_opened: u64,
    pub server_hgei: String,
    pub contract_schema_id: String,
}

/// Length-1 (`[root]`) or length-2 (`[root, child]`) `HCapTokenV3` delegation chain presented by a caller.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HcapPresentation {
    pub chain: Vec<String>,
    #[serde(default)]
    pub parent_transport_pk_hex: Option<String>,
    #[serde(default)]
    pub parent_hcap_pk_hex: Option<String>,
}

/// Canonical decrypted RPC request envelope carried inside an authenticated `HES-Aligned v3` frame.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RpcEnvelope {
    pub req_id: u32,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub hcap_chain: Option<HcapPresentation>,
    #[serde(default)]
    pub body: Value,
}

/// Cryptographically verified per-connection client identity bound during the `X-Wing` handshake PoP.
#[derive(Debug, Clone)]
pub struct VerifiedClientIdentity {
    /// Self-certifying 256-bit `HgeiV3` derived from `(transport_pk || hcap_pk)`.
    pub session_hgei: HgeiV3,
    /// Verified `DomainContext::TransportKeyCert` Ed25519 public key.
    pub transport_pk: [u8; 32],
    /// Verified `DomainContext::HcapCapabilityToken` Ed25519 public key.
    pub hcap_pk: [u8; 32],
}
