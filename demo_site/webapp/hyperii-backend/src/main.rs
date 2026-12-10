#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderValue, Method};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Config as PgConfig, Pool, Runtime};
use futures_util::{SinkExt, StreamExt};
use hyperii_crypto::{
    blake3_derive_key, random_bytes_32, CascadingBloomFilter, DomainContext, HCapTokenV3, HgeiV3,
};
use hyperii_hcs::{verify_ai_human_hitl_gate, CanonicalErrorCategory, Tainted};
use hyperii_hnx::HnxShortHeaderV3;
use hyperii_wasm::{
    build_handshake_pop_transcript, compute_hitl_committed_msg_id, decode_hcap_wire,
    derive_session_hgei, encode_hcap_wire, HyperIISession,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, watch, Mutex, RwLock};
use tokio_postgres::NoTls;
use tower_http::cors::{Any, CorsLayer};
use tracing::{error, info, warn};
use uuid::Uuid;

// Wire framing tags on `/hyperii` binary WebSocket tunnel
const TAG_SERVER_HELLO: u8 = 0x01;
const TAG_CLIENT_HELLO: u8 = 0x02;
const TAG_HANDSHAKE_OK: u8 = 0x03;
const TAG_SEALED_FRAME: u8 = 0x10;

// HES Operation IDs
const OP_HEALTH_GET: u64 = 1;
const OP_AUTH_LOGIN: u64 = 2;
const OP_AUTH_REGISTER: u64 = 3;
const OP_AUTH_ME: u64 = 4;
const OP_POSTS_LIST: u64 = 5;
const OP_POSTS_GET: u64 = 6;
const OP_POSTS_CREATE: u64 = 7;
const OP_POSTS_UPDATE: u64 = 8;
const OP_POSTS_DELETE: u64 = 9;
const OP_POSTS_BULK_EXPORT: u64 = 10;
const OP_HCAP_REVOKE: u64 = 11;
const OP_AI_PROCESS_SUBMISSION: u64 = 12;
const OP_AI_MODERATE_DELETE: u64 = 13;
const OP_ADMIN_REGISTER_ENCLAVE_PK: u64 = 14;

const OP_RPC_RESPONSE: u64 = 100;
const OP_BULK_CHUNK: u64 = 101;
const OP_LIVE_EVENT: u64 = 200;
const OP_TELEMETRY_UPDATE: u64 = 201;

const BULK_EXPORT_TARGET_BYTES: usize = 50 * 1024 * 1024; // 50 MiB
const BULK_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB encrypted P3 HES chunks

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthUser {
    id: i32,
    email: String,
    #[serde(rename = "fullName")]
    full_name: String,
    role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtClaims {
    id: i32,
    email: String,
    #[serde(rename = "fullName")]
    full_name: String,
    role: String,
    exp: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BlogPost {
    id: i32,
    author_id: i32,
    title: String,
    slug: String,
    excerpt: String,
    content: String,
    category: String,
    published: bool,
    extra_fields: Value,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    author_email: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetrySnapshot {
    aead_tag_fail: u64,
    replay_dropped: u64,
    flip_deduplicated: u64,
    hcap_rejected: u64,
    taint_blocked: u64,
    hitl_blocked: u64,
    active_sessions: u64,
    total_frames_sealed: u64,
    total_frames_opened: u64,
    server_hgei: String,
}

#[derive(Default)]
struct TelemetryCounters {
    aead_tag_fail: AtomicU64,
    replay_dropped: AtomicU64,
    flip_deduplicated: AtomicU64,
    hcap_rejected: AtomicU64,
    taint_blocked: AtomicU64,
    hitl_blocked: AtomicU64,
    active_sessions: AtomicU64,
    total_frames_sealed: AtomicU64,
    total_frames_opened: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
struct LiveEvent {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    post: Option<BlogPost>,
    #[serde(rename = "postId", skip_serializing_if = "Option::is_none")]
    post_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    published: Option<bool>,
}

#[allow(clippy::large_enum_variant)]
enum FlipCacheEntry {
    InFlight(watch::Receiver<Option<Result<BlogPost, String>>>),
    Completed(BlogPost),
}

struct AppState {
    pool: Pool,
    jwt_secret: String,
    service_hgei: HgeiV3,
    server_hgei: String,
    issuer_sk: [u8; 32],
    issuer_pk: [u8; 32],
    ccbf: RwLock<CascadingBloomFilter>,
    human_approver_pk: RwLock<[u8; 32]>,
    telemetry: TelemetryCounters,
    events_tx: broadcast::Sender<LiveEvent>,
    telemetry_tx: broadcast::Sender<TelemetrySnapshot>,
    flip_cache: Mutex<HashMap<u64, FlipCacheEntry>>,
    next_dcid: AtomicU64,
}

impl AppState {
    fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            aead_tag_fail: self.telemetry.aead_tag_fail.load(Ordering::Relaxed),
            replay_dropped: self.telemetry.replay_dropped.load(Ordering::Relaxed),
            flip_deduplicated: self.telemetry.flip_deduplicated.load(Ordering::Relaxed),
            hcap_rejected: self.telemetry.hcap_rejected.load(Ordering::Relaxed),
            taint_blocked: self.telemetry.taint_blocked.load(Ordering::Relaxed),
            hitl_blocked: self.telemetry.hitl_blocked.load(Ordering::Relaxed),
            active_sessions: self.telemetry.active_sessions.load(Ordering::Relaxed),
            total_frames_sealed: self.telemetry.total_frames_sealed.load(Ordering::Relaxed),
            total_frames_opened: self.telemetry.total_frames_opened.load(Ordering::Relaxed),
            server_hgei: self.server_hgei.clone(),
        }
    }

    fn broadcast_telemetry(&self) {
        let _ = self.telemetry_tx.send(self.snapshot());
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct HcapPresentation {
    /// Length 1 (`[root_wire_hex]`) or length 2 (`[root_wire_hex, child_wire_hex]`)
    chain: Vec<String>,
    #[serde(default)]
    parent_transport_pk_hex: Option<String>,
    #[serde(default)]
    parent_hcap_pk_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcEnvelope {
    req_id: u32,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    hcap_chain: Option<HcapPresentation>,
    #[serde(default)]
    body: Value,
}

#[derive(Debug, Clone)]
struct VerifiedClientIdentity {
    session_hgei: HgeiV3,
    transport_pk: [u8; 32],
    hcap_pk: [u8; 32],
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err("Invalid hex length (odd)".to_string());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex digit".to_string())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex digit".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn decode_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let raw = from_hex(s)?;
    if raw.len() != N {
        return Err(format!("{label}: expected {N} bytes, got {}", raw.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn now_utc_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mint_session_hcap(
    state: &AppState,
    user: &AuthUser,
    client_id: &VerifiedClientIdentity,
) -> Value {
    let rand32 = random_bytes_32().unwrap_or([0x42u8; 32]);
    let mut token_id = [0u8; 16];
    token_id.copy_from_slice(&rand32[0..16]);

    let allowed_ops: Vec<u32> = if user.role == "admin" {
        vec![5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    } else {
        vec![5, 6, 12]
    };
    let max_cost_budget = if user.role == "admin" { 1_000 } else { 100 };
    let grant_expiry_utc_s = now_utc_secs() + 12 * 3600;

    let mut token = HCapTokenV3 {
        token_id,
        issuer_hgei: state.service_hgei,
        audience_hgei: client_id.session_hgei,
        target_service_hgei: state.service_hgei,
        allowed_ops: allowed_ops.clone(),
        max_cost_budget,
        grant_expiry_utc_s,
        heartbeat_window_s: 60,
        signature: [0u8; 64],
    };
    token.sign(&state.issuer_sk);
    let wire_hex = to_hex(&encode_hcap_wire(&token));

    json!({
        "chain": [wire_hex],
        "tokenIdHex": to_hex(&token.token_id),
        "issuerHgei": state.server_hgei,
        "audienceHgei": client_id.session_hgei.to_bech32m(),
        "targetServiceHgei": state.server_hgei,
        "parentTransportPkHex": to_hex(&client_id.transport_pk),
        "parentHcapPkHex": to_hex(&client_id.hcap_pk),
        "allowedOps": allowed_ops,
        "maxCostBudget": max_cost_budget,
        "grantExpiryUtcS": grant_expiry_utc_s,
        "heartbeatWindowS": 60
    })
}

/// Full authentic HCapTokenV3 delegation chain verification (`ADR-319`).
///
/// Supports length-1 (`[root_token]`) and length-2 (`[root_token, child_token]`) offline-attenuated
/// capability chains. Checks Ed25519 signatures, self-certifying `HgeiV3` parent key binding,
/// monotonic narrowing (`allowed_ops`, `max_cost_budget`, `grant_expiry_utc_s`, `target_service_hgei`),
/// Holder-of-Key binding to `verified_session_hgei`, and O(1) `CascadingBloomFilter` revocation
/// against BOTH `root_token.token_id` and `child_token.token_id`.
async fn verify_hcap_chain(
    state: &AppState,
    presentation: Option<&HcapPresentation>,
    verified_session_hgei: &HgeiV3,
    op_id: u32,
    requested_cost: u64,
) -> Result<HCapTokenV3, String> {
    let record_reject = |token_aud: String, err: String| -> String {
        state.telemetry.hcap_rejected.fetch_add(1, Ordering::Relaxed);
        state.broadcast_telemetry();
        warn!(
            "HCAP_REJECTED session_hgei={} token_audience={} op_id={} error=\"{}\"",
            verified_session_hgei.to_bech32m(),
            token_aud,
            op_id,
            err
        );
        err
    };

    let Some(pres) = presentation else {
        return Err(record_reject(
            "none".to_string(),
            "PERMISSION_DENIED: Missing HCapTokenV3 capability chain".to_string(),
        ));
    };

    if pres.chain.is_empty() || pres.chain.len() > 2 {
        return Err(record_reject(
            "invalid".to_string(),
            format!(
                "PERMISSION_DENIED: Invalid HCap delegation chain length ({})",
                pres.chain.len()
            ),
        ));
    }

    let root_bytes = from_hex(&pres.chain[0])
        .map_err(|e| record_reject("malformed".to_string(), format!("PERMISSION_DENIED: {e}")))?;
    let root = decode_hcap_wire(&root_bytes)
        .map_err(|e| record_reject("malformed".to_string(), format!("PERMISSION_DENIED: {e}")))?;

    let now_s = now_utc_secs();
    let ccbf = state.ccbf.read().await;

    if pres.chain.len() == 1 {
        root.verify_authenticated_invocation(
            &state.issuer_pk,
            verified_session_hgei,
            &state.service_hgei,
            op_id,
            requested_cost,
            now_s,
            &ccbf,
        )
        .map_err(|e| record_reject(root.audience_hgei.to_bech32m(), e.to_string()))?;
        return Ok(root);
    }

    // Length-2 offline-attenuated delegation chain: [root_token, child_token]
    // 1. Verify root signature against state.issuer_pk & root validity/revocation
    if !root.verify_signature(&state.issuer_pk) {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Invalid HCapTokenV3 Ed25519 signature".to_string(),
        ));
    }
    if root.target_service_hgei != state.service_hgei {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Target service HGEI mismatch".to_string(),
        ));
    }
    if now_s > root.grant_expiry_utc_s {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Capability token expired".to_string(),
        ));
    }
    if ccbf.is_revoked(&root.token_id) {
        return Err(record_reject(
            root.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Token revoked in CCBF real-time filter".to_string(),
        ));
    }

    // 2. Decode child token & verify self-certifying parent holder public keys match root.audience_hgei
    let child_bytes = from_hex(&pres.chain[1])
        .map_err(|e| record_reject("malformed_child".to_string(), format!("PERMISSION_DENIED: {e}")))?;
    let child = decode_hcap_wire(&child_bytes)
        .map_err(|e| record_reject("malformed_child".to_string(), format!("PERMISSION_DENIED: {e}")))?;

    let parent_tpk_hex = pres.parent_transport_pk_hex.as_deref().ok_or_else(|| {
        record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Missing parent_transport_pk_hex for delegation chain".to_string(),
        )
    })?;
    let parent_hpk_hex = pres.parent_hcap_pk_hex.as_deref().ok_or_else(|| {
        record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Missing parent_hcap_pk_hex for delegation chain".to_string(),
        )
    })?;
    let parent_transport_pk = decode_hex_fixed::<32>(parent_tpk_hex, "parent_transport_pk")
        .map_err(|e| record_reject(child.audience_hgei.to_bech32m(), format!("PERMISSION_DENIED: {e}")))?;
    let parent_hcap_pk = decode_hex_fixed::<32>(parent_hpk_hex, "parent_hcap_pk")
        .map_err(|e| record_reject(child.audience_hgei.to_bech32m(), format!("PERMISSION_DENIED: {e}")))?;

    let derived_parent_hgei = derive_session_hgei(&parent_transport_pk, &parent_hcap_pk);
    if derived_parent_hgei != root.audience_hgei {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Parent holder public key does not derive root audience_hgei"
                .to_string(),
        ));
    }
    if child.issuer_hgei != root.audience_hgei {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Child issuer_hgei does not match parent audience_hgei".to_string(),
        ));
    }

    // 3. Verify child signature against parent_hcap_pk under DomainContext::HcapCapabilityToken
    if !child.verify_signature(&parent_hcap_pk) {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Invalid HCapTokenV3 Ed25519 signature".to_string(),
        ));
    }

    // 4. Enforce strict monotonic attenuation invariants (child cannot widen root authority)
    if child.target_service_hgei != root.target_service_hgei
        || child.max_cost_budget > root.max_cost_budget
        || child.grant_expiry_utc_s > root.grant_expiry_utc_s
        || !child
            .allowed_ops
            .iter()
            .all(|op| root.allowed_ops.contains(op))
    {
        return Err(record_reject(
            child.audience_hgei.to_bech32m(),
            "PERMISSION_DENIED: Child token violates monotonic attenuation bounds".to_string(),
        ));
    }

    // 5. Verify child Holder-of-Key session binding, op scope, budget, expiry, and child CCBF revocation
    child
        .verify_invocation(
            verified_session_hgei,
            &state.service_hgei,
            op_id,
            requested_cost,
            now_s,
            &ccbf,
        )
        .map_err(|e| record_reject(child.audience_hgei.to_bech32m(), e.to_string()))?;

    Ok(child)
}

struct OutboundFrame {
    traffic_class: u8,
    op_id: u64,
    payload: Vec<u8>,
}

#[derive(Clone)]
struct PriorityTx {
    p0: mpsc::Sender<OutboundFrame>,
    p1: mpsc::Sender<OutboundFrame>,
    p2: mpsc::Sender<OutboundFrame>,
    p3: mpsc::Sender<OutboundFrame>,
}

impl PriorityTx {
    async fn send(&self, traffic_class: u8, op_id: u64, payload: Vec<u8>) -> bool {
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
}

fn parse_database_url(url: &str) -> PgConfig {
    let mut cfg = PgConfig::new();
    let trimmed = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .unwrap_or(url);
    let (auth_part, host_db) = trimmed.split_once('@').unwrap_or(("postgres:postgres", trimmed));
    let (user, pass) = auth_part.split_once(':').unwrap_or((auth_part, "postgres"));
    let (host_port, db_name) = host_db.split_once('/').unwrap_or((host_db, "standarddispatch"));
    let (host, port_str) = host_port.split_once(':').unwrap_or((host_port, "5432"));
    let port = port_str.parse::<u16>().unwrap_or(5432);

    cfg.user = Some(user.to_string());
    cfg.password = Some(pass.to_string());
    cfg.host = Some(host.to_string());
    cfg.port = Some(port);
    cfg.dbname = Some(db_name.split('?').next().unwrap_or("standarddispatch").to_string());
    cfg
}

fn sign_jwt(user: &AuthUser, secret: &str) -> Result<String, String> {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as usize
        + 12 * 3600;
    let claims = JwtClaims {
        id: user.id,
        email: user.email.clone(),
        full_name: user.full_name.clone(),
        role: user.role.clone(),
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("JWT signing failed: {e}"))
}

fn verify_jwt(token: Option<&str>, secret: &str) -> Option<AuthUser> {
    let raw = token?.trim();
    if raw.is_empty() {
        return None;
    }
    let data = decode::<JwtClaims>(
        raw,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .ok()?;
    Some(AuthUser {
        id: data.claims.id,
        email: data.claims.email,
        full_name: data.claims.full_name,
        role: data.claims.role,
    })
}

fn slugify(title: &str) -> String {
    let mut base = String::new();
    let mut prev_dash = false;
    for ch in title.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch);
            prev_dash = false;
        } else if (ch.is_whitespace() || ch == '-') && !prev_dash && !base.is_empty() {
            base.push('-');
            prev_dash = true;
        }
        if base.len() >= 70 {
            break;
        }
    }
    let trimmed = base.trim_matches('-');
    let prefix = if trimmed.is_empty() { "post" } else { trimmed };
    let suffix = &Uuid::new_v4().simple().to_string()[..6];
    format!("{prefix}-{suffix}")
}

fn build_excerpt(content: &str, provided: Option<&str>) -> String {
    if let Some(p) = provided {
        let t = p.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    let normalized: String = content.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.len() > 160 {
        format!("{}...", &normalized[..157])
    } else {
        normalized
    }
}

struct ValidatedPost {
    title: String,
    content: String,
    category: String,
    published: bool,
    excerpt: String,
    extra_fields: Value,
}

fn validate_post_input(body: &Value) -> Result<ValidatedPost, String> {
    let obj = body
        .as_object()
        .ok_or_else(|| "Request body must be a JSON object.".to_string())?;

    let title_raw = obj
        .get("title")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Title and content must be strings.".to_string())?;
    let content_raw = obj
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Title and content must be strings.".to_string())?;

    let title = title_raw.trim().to_string();
    let content = content_raw.trim().to_string();
    if title.is_empty() || content.is_empty() {
        return Err("Title and content are required.".to_string());
    }
    if title.len() > 300 {
        return Err("Title must be 300 characters or fewer.".to_string());
    }
    if content.len() > 100_000 {
        return Err("Content must be 100,000 characters or fewer.".to_string());
    }

    let category = match obj.get("category") {
        None | Some(Value::Null) => "General".to_string(),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.len() > 80 {
                return Err("Category must be 80 characters or fewer.".to_string());
            }
            if t.is_empty() {
                "General".to_string()
            } else {
                t.to_string()
            }
        }
        Some(_) => return Err("Category must be a string.".to_string()),
    };

    let excerpt_opt = match obj.get("excerpt") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.trim().len() > 1000 {
                return Err("Excerpt must be 1,000 characters or fewer.".to_string());
            }
            Some(s.as_str())
        }
        Some(_) => return Err("Excerpt must be a string.".to_string()),
    };

    let published = match obj.get("published") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("Published must be a boolean.".to_string()),
    };

    let extra_fields = match obj.get("extra_fields") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => return Err("extra_fields must be a JSON object.".to_string()),
    };

    Ok(ValidatedPost {
        excerpt: build_excerpt(&content, excerpt_opt),
        title,
        content,
        category,
        published,
        extra_fields,
    })
}

fn row_to_post(row: &tokio_postgres::Row) -> BlogPost {
    BlogPost {
        id: row.get("id"),
        author_id: row.get("author_id"),
        title: row.get("title"),
        slug: row.get("slug"),
        excerpt: row.get("excerpt"),
        content: row.get("content"),
        category: row.get("category"),
        published: row.get("published"),
        extra_fields: row.get("extra_fields"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        author_name: row.try_get("author_name").ok(),
        author_email: row.try_get("author_email").ok(),
    }
}

async fn query_health_json(state: &Arc<AppState>) -> Value {
    let active_sessions = state.telemetry.active_sessions.load(Ordering::Relaxed);
    match state.pool.get().await {
        Ok(client) => match client
            .query_one("SELECT COUNT(*)::bigint FROM posts WHERE published = true", &[])
            .await
        {
            Ok(row) => {
                let count: i64 = row.get(0);
                json!({
                    "ok": true,
                    "service": "StandardDispatch Blog (HyperII v3.0)",
                    "protocol": "HyperII v3.0 (X-Wing ML-KEM-768+X25519 + ChaCha20-Poly1305 + HES + CPCP + FLIP)",
                    "serverHgei": state.server_hgei,
                    "postgres": {
                        "connected": true,
                        "postCount": count
                    },
                    "activeWsClients": active_sessions,
                    "telemetry": state.snapshot()
                })
            }
            Err(e) => json!({
                "ok": false,
                "service": "StandardDispatch Blog (HyperII v3.0)",
                "postgres": { "connected": false, "postCount": 0, "error": e.to_string() },
                "activeWsClients": active_sessions,
                "telemetry": state.snapshot()
            }),
        },
        Err(e) => json!({
            "ok": false,
            "service": "StandardDispatch Blog (HyperII v3.0)",
            "postgres": { "connected": false, "postCount": 0, "error": e.to_string() },
            "activeWsClients": active_sessions,
            "telemetry": state.snapshot()
        }),
    }
}

async fn http_health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(query_health_json(&state).await)
}

async fn http_telemetry(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "telemetry": state.snapshot()
    }))
}

async fn http_security_metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let snap = state.snapshot();
    let approver_pk = *state.human_approver_pk.read().await;
    Json(json!({
        "ok": true,
        "protocol": "HyperII/3.0",
        "server_hgei": snap.server_hgei,
        "human_approver_pk_hex": to_hex(&approver_pk),
        "aead_tag_fail": snap.aead_tag_fail,
        "replay_dropped": snap.replay_dropped,
        "flip_deduplicated": snap.flip_deduplicated,
        "hcap_rejected": snap.hcap_rejected,
        "taint_blocked": snap.taint_blocked,
        "hitl_blocked": snap.hitl_blocked,
        "active_sessions": snap.active_sessions,
        "telemetry": snap
    }))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_hyperii_socket(socket, state))
}

fn encode_server_hello(dcid: u64, hgei: &str, ek: &[u8]) -> Vec<u8> {
    let hgei_bytes = hgei.as_bytes();
    let mut out = Vec::with_capacity(1 + 8 + 2 + hgei_bytes.len() + ek.len());
    out.push(TAG_SERVER_HELLO);
    out.extend_from_slice(&dcid.to_le_bytes());
    out.extend_from_slice(&(hgei_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(hgei_bytes);
    out.extend_from_slice(ek);
    out
}

#[allow(clippy::too_many_arguments)]
async fn send_rpc_reply(
    tx: &PriorityTx,
    traffic_class: u8,
    req_id: u32,
    ok: bool,
    status: u16,
    data: Value,
    error: Option<String>,
    flip_deduplicated: bool,
    telemetry: TelemetrySnapshot,
) {
    let payload = serde_json::to_vec(&json!({
        "reqId": req_id,
        "ok": ok,
        "status": status,
        "data": data,
        "error": error,
        "flipDeduplicated": flip_deduplicated,
        "telemetry": telemetry,
    }))
    .unwrap_or_default();
    let _ = tx.send(traffic_class, OP_RPC_RESPONSE, payload).await;
}

async fn handle_hyperii_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut ws_sink, mut ws_stream) = socket.split();

    let dcid = state.next_dcid.fetch_add(1, Ordering::Relaxed);
    let seed = format!("standarddispatch-hyperii-v3-server-session-{dcid}");
    let mut session = HyperIISession::new(seed.as_bytes(), dcid);
    let server_ek = session.handshake_public_key();
    let server_hgei = session.local_hgei_bech32m();

    // Step 1: Transmit SERVER_HELLO (dcid + HGEI + 1,216B X-Wing ML-KEM-768+X25519 public key)
    let hello = encode_server_hello(dcid, &server_hgei, &server_ek);
    if ws_sink.send(Message::Binary(hello)).await.is_err() {
        return;
    }

    // Step 2: Receive CLIENT_HELLO carrying fresh transcript-bound Ed25519 Proof-of-Possession:
    // `[TAG_CLIENT_HELLO(1) | client_transport_pk(32) | client_hcap_pk(32) | xwing_ct(1120) | pop_sig(64)] = 1249 bytes`
    const CLIENT_HELLO_POP_LEN: usize = 1 + 32 + 32 + 1120 + 64;
    let (client_ct, verified_client) = loop {
        match ws_stream.next().await {
            Some(Ok(Message::Binary(bytes))) if bytes.first() == Some(&TAG_CLIENT_HELLO) => {
                if bytes.len() != CLIENT_HELLO_POP_LEN {
                    warn!(
                        "HANDSHAKE_POP_REJECTED reason=\"Invalid CLIENT_HELLO length: expected {}, got {}\"",
                        CLIENT_HELLO_POP_LEN,
                        bytes.len()
                    );
                    state.telemetry.hcap_rejected.fetch_add(1, Ordering::Relaxed);
                    state.broadcast_telemetry();
                    return;
                }
                let mut client_transport_pk = [0u8; 32];
                client_transport_pk.copy_from_slice(&bytes[1..33]);
                let mut client_hcap_pk = [0u8; 32];
                client_hcap_pk.copy_from_slice(&bytes[33..65]);
                let ct = bytes[65..1185].to_vec();
                let mut pop_sig = [0u8; 64];
                pop_sig.copy_from_slice(&bytes[1185..1249]);

                let transcript =
                    build_handshake_pop_transcript(&server_ek, &ct, dcid, &client_hcap_pk);
                if !DomainContext::TransportKeyCert.verify_domain(
                    &client_transport_pk,
                    &transcript,
                    &pop_sig,
                ) {
                    warn!(
                        "HANDSHAKE_POP_REJECTED dcid={} reason=\"Invalid TransportKeyCert Ed25519 Proof-of-Possession signature\"",
                        dcid
                    );
                    state.telemetry.hcap_rejected.fetch_add(1, Ordering::Relaxed);
                    state.broadcast_telemetry();
                    return;
                }

                let verified_session_hgei =
                    derive_session_hgei(&client_transport_pk, &client_hcap_pk);
                break (
                    ct,
                    VerifiedClientIdentity {
                        session_hgei: verified_session_hgei,
                        transport_pk: client_transport_pk,
                        hcap_pk: client_hcap_pk,
                    },
                );
            }
            Some(Ok(Message::Ping(p))) => {
                let _ = ws_sink.send(Message::Pong(p)).await;
            }
            Some(Ok(Message::Close(_))) | None => return,
            _ => continue,
        }
    };

    if let Err(err) = session.complete_handshake(&client_ct) {
        warn!("X-Wing decapsulation failed: {err}");
        state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
        state.broadcast_telemetry();
        return;
    }

    let verified_client = Arc::new(verified_client);
    state.telemetry.active_sessions.fetch_add(1, Ordering::Relaxed);
    let welcome_payload = serde_json::to_vec(&json!({
        "ok": true,
        "dcid": dcid,
        "serverHgei": state.server_hgei,
        "sessionHgei": server_hgei,
        "verifiedClientHgei": verified_client.session_hgei.to_bech32m(),
        "cipher": "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 + HCapV3 + Tainted<T>/HITL + HES-Aligned v3",
        "telemetry": state.snapshot()
    }))
    .unwrap_or_default();

    let welcome_sealed = match session.seal_frame(0, 0, 0, OP_TELEMETRY_UPDATE, &welcome_payload) {
        Ok(f) => f,
        Err(e) => {
            error!("Failed to seal welcome frame: {e}");
            state.telemetry.active_sessions.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };
    let _ = session.ack_cpcp_credits(0, (16 + 24 + ((welcome_payload.len() + 7) & !7)) as u64);
    state.telemetry.total_frames_sealed.fetch_add(1, Ordering::Relaxed);

    let mut ok_msg = Vec::with_capacity(1 + welcome_sealed.len());
    ok_msg.push(TAG_HANDSHAKE_OK);
    ok_msg.extend_from_slice(&welcome_sealed);
    if ws_sink.send(Message::Binary(ok_msg)).await.is_err() {
        state.telemetry.active_sessions.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    state.broadcast_telemetry();

    // Shared session guarded for concurrent RX open + strict-priority TX seal
    let session = Arc::new(Mutex::new(session));
    let verified_pns = Arc::new(Mutex::new(HashSet::<u32>::new()));

    // 4-Pool CPCP Strict-Priority Channels (P0 > P1 > P2 > P3)
    let (p0_tx, mut p0_rx) = mpsc::channel::<OutboundFrame>(64);
    let (p1_tx, mut p1_rx) = mpsc::channel::<OutboundFrame>(128);
    let (p2_tx, mut p2_rx) = mpsc::channel::<OutboundFrame>(128);
    let (p3_tx, mut p3_rx) = mpsc::channel::<OutboundFrame>(4);

    let priority_tx = PriorityTx {
        p0: p0_tx,
        p1: p1_tx,
        p2: p2_tx,
        p3: p3_tx,
    };

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Writer Task: Strict CPCP Priority Scheduler (`biased;` guarantees P0 preempts P3 bulk!)
    let writer_session = Arc::clone(&session);
    let writer_state = Arc::clone(&state);
    let writer_handle = tokio::spawn(async move {
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => None,
                Some(f) = p0_rx.recv() => Some(f),
                Some(f) = p1_rx.recv() => Some(f),
                Some(f) = p2_rx.recv() => Some(f),
                Some(f) = p3_rx.recv() => Some(f),
                else => None,
            };

            let Some(frame) = next_frame else {
                break;
            };

            let wire_packet = {
                let mut sess = writer_session.lock().await;
                let padded_hes = (24 + frame.payload.len() + 7) & !7;
                let credit_bytes = (16 + padded_hes) as u64;
                let res = sess.seal_frame(frame.traffic_class, 0, 0, frame.op_id, &frame.payload);
                if res.is_ok() {
                    let _ = sess.ack_cpcp_credits(frame.traffic_class, credit_bytes);
                }
                res
            };

            match wire_packet {
                Ok(sealed) => {
                    writer_state
                        .telemetry
                        .total_frames_sealed
                        .fetch_add(1, Ordering::Relaxed);
                    let mut out = Vec::with_capacity(1 + sealed.len());
                    out.push(TAG_SEALED_FRAME);
                    out.extend_from_slice(&sealed);
                    if ws_sink.send(Message::Binary(out)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    warn!("Seal frame failed (class {}): {e}", frame.traffic_class);
                }
            }
        }
    });

    // Live Event Push Forwarder (P1)
    let mut events_rx = state.events_tx.subscribe();
    let ev_tx = priority_tx.clone();
    let mut ev_shutdown = shutdown_tx.subscribe();
    let events_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = ev_shutdown.changed() => break,
                res = events_rx.recv() => {
                    if let Ok(event) = res {
                        if let Ok(bytes) = serde_json::to_vec(&event) {
                            if !ev_tx.send(1, OP_LIVE_EVENT, bytes).await {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    // Live Telemetry Push Forwarder (P0)
    let mut tel_rx = state.telemetry_tx.subscribe();
    let tel_tx = priority_tx.clone();
    let mut tel_shutdown = shutdown_tx.subscribe();
    let telemetry_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tel_shutdown.changed() => break,
                res = tel_rx.recv() => {
                    if let Ok(snap) = res {
                        if let Ok(bytes) = serde_json::to_vec(&snap) {
                            if !tel_tx.send(0, OP_TELEMETRY_UPDATE, bytes).await {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    // Reader Loop: Receive encrypted binary frames, authenticate, verify replay window & FLIP, dispatch
    while let Some(msg) = ws_stream.next().await {
        match msg {
            Ok(Message::Binary(bytes)) => {
                if bytes.first() != Some(&TAG_SEALED_FRAME) || bytes.len() < 33 {
                    state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
                    state.broadcast_telemetry();
                    continue;
                }
                let packet = &bytes[1..];
                let maybe_pn = if packet.len() >= 16 {
                    let mut aad = [0u8; 16];
                    aad.copy_from_slice(&packet[0..16]);
                    HnxShortHeaderV3::decode(&aad).ok().map(|h| h.truncated_pn)
                } else {
                    None
                };

                let opened = {
                    let mut sess = session.lock().await;
                    match sess.open_frame(packet) {
                        Ok(payload) => Ok((
                            payload,
                            sess.last_rx_traffic_class(),
                            sess.last_rx_op_id(),
                            sess.last_rx_flip_key(),
                            sess.last_rx_flip_status(),
                        )),
                        Err(e) => Err(e),
                    }
                };

                match opened {
                    Ok((payload, tc, op_id, flip_key, flip_status)) => {
                        if let Some(pn) = maybe_pn {
                            verified_pns.lock().await.insert(pn);
                        }
                        state
                            .telemetry
                            .total_frames_opened
                            .fetch_add(1, Ordering::Relaxed);

                        let req_env: RpcEnvelope = match serde_json::from_slice(&payload) {
                            Ok(env) => env,
                            Err(e) => {
                                warn!("Malformed decrypted RPC payload: {e}");
                                continue;
                            }
                        };

                        let task_state = Arc::clone(&state);
                        let task_tx = priority_tx.clone();
                        let task_client = Arc::clone(&verified_client);
                        tokio::spawn(async move {
                            dispatch_rpc(
                                task_state,
                                task_tx,
                                task_client,
                                tc,
                                op_id,
                                flip_key,
                                flip_status,
                                req_env,
                            )
                            .await;
                        });
                    }
                    Err(err_msg) => {
                        let is_replay = if let Some(pn) = maybe_pn {
                            verified_pns.lock().await.contains(&pn)
                        } else {
                            false
                        };
                        if is_replay || err_msg.contains("REPLAY") || err_msg.contains("STALE") {
                            state
                                .telemetry
                                .replay_dropped
                                .fetch_add(1, Ordering::Relaxed);
                            warn!("HyperII anti-replay dropped packet: {err_msg}");
                        } else {
                            state
                                .telemetry
                                .aead_tag_fail
                                .fetch_add(1, Ordering::Relaxed);
                            warn!("HyperII AEAD authentication rejected packet: {err_msg}");
                        }
                        state.broadcast_telemetry();
                    }
                }
            }
            Ok(Message::Text(_)) => {
                // Reject raw plaintext JSON injection on binary tunnel
                state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
                state.broadcast_telemetry();
            }
            Ok(Message::Close(_)) => break,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            Err(_) => break,
        }
    }

    let _ = shutdown_tx.send(true);
    events_handle.abort();
    telemetry_handle.abort();
    writer_handle.abort();
    state.telemetry.active_sessions.fetch_sub(1, Ordering::Relaxed);
    state.broadcast_telemetry();
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_rpc(
    state: Arc<AppState>,
    tx: PriorityTx,
    client_id: Arc<VerifiedClientIdentity>,
    traffic_class: u8,
    op_id: u64,
    flip_key: u64,
    flip_status: u8,
    env: RpcEnvelope,
) {
    let req_id = env.req_id;
    let requester = verify_jwt(env.token.as_deref(), &state.jwt_secret);

    match op_id {
        OP_HEALTH_GET => {
            let health = query_health_json(&state).await;
            send_rpc_reply(&tx, 0, req_id, true, 200, health, None, false, state.snapshot()).await;
        }
        OP_AUTH_LOGIN => {
            let Some(email) = env.body.get("email").and_then(|v| v.as_str()) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Email and password must be strings.".into()), false, state.snapshot()).await;
                return;
            };
            let Some(password) = env.body.get("password").and_then(|v| v.as_str()) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Email and password must be strings.".into()), false, state.snapshot()).await;
                return;
            };
            let email_norm = email.trim().to_lowercase();
            if email_norm.is_empty() || password.is_empty() {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Email and password are required.".into()), false, state.snapshot()).await;
                return;
            }
            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            match client
                .query_opt(
                    "SELECT id, email, password_hash, full_name, role FROM users WHERE email = $1 LIMIT 1",
                    &[&email_norm],
                )
                .await
            {
                Ok(Some(row)) => {
                    let hash: String = row.get("password_hash");
                    let pass_owned = password.to_string();
                    let verified = tokio::task::spawn_blocking(move || bcrypt::verify(pass_owned, &hash))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(false);
                    if !verified {
                        send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Invalid email or password.".into()), false, state.snapshot()).await;
                        return;
                    }
                    let user = AuthUser {
                        id: row.get("id"),
                        email: row.get("email"),
                        full_name: row.get("full_name"),
                        role: row.get("role"),
                    };
                    match sign_jwt(&user, &state.jwt_secret) {
                        Ok(token) => {
                            let hcap_bundle = mint_session_hcap(&state, &user, &client_id);
                            send_rpc_reply(
                                &tx,
                                1,
                                req_id,
                                true,
                                200,
                                json!({
                                    "ok": true,
                                    "token": token,
                                    "user": user,
                                    "hcapBundle": hcap_bundle
                                }),
                                None,
                                false,
                                state.snapshot(),
                            )
                            .await;
                        }
                        Err(e) => {
                            send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e), false, state.snapshot()).await;
                        }
                    }
                }
                Ok(None) => {
                    send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Invalid email or password.".into()), false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                }
            }
        }
        OP_AUTH_REGISTER => {
            let Some(email) = env.body.get("email").and_then(|v| v.as_str()) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Email and password must be strings.".into()), false, state.snapshot()).await;
                return;
            };
            let Some(password) = env.body.get("password").and_then(|v| v.as_str()) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Email and password must be strings.".into()), false, state.snapshot()).await;
                return;
            };
            let full_name = env
                .body
                .get("fullName")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("Blog Reader")
                .to_string();
            let email_norm = email.trim().to_lowercase();
            if email_norm.is_empty() || !email_norm.contains('@') || password.len() < 6 {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Valid email and password (min 6 chars) are required.".into()), false, state.snapshot()).await;
                return;
            }
            let pass_owned = password.to_string();
            let hash = match tokio::task::spawn_blocking(move || bcrypt::hash(pass_owned, 10)).await {
                Ok(Ok(h)) => h,
                _ => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some("Password hashing failed.".into()), false, state.snapshot()).await;
                    return;
                }
            };
            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            match client
                .query_one(
                    "INSERT INTO users (email, password_hash, full_name, role) VALUES ($1, $2, $3, 'reader') RETURNING id, email, full_name, role",
                    &[&email_norm, &hash, &full_name],
                )
                .await
            {
                Ok(row) => {
                    let user = AuthUser {
                        id: row.get("id"),
                        email: row.get("email"),
                        full_name: row.get("full_name"),
                        role: row.get("role"),
                    };
                    match sign_jwt(&user, &state.jwt_secret) {
                        Ok(token) => {
                            let hcap_bundle = mint_session_hcap(&state, &user, &client_id);
                            send_rpc_reply(
                                &tx,
                                1,
                                req_id,
                                true,
                                201,
                                json!({
                                    "ok": true,
                                    "token": token,
                                    "user": user,
                                    "hcapBundle": hcap_bundle
                                }),
                                None,
                                false,
                                state.snapshot(),
                            )
                            .await;
                        }
                        Err(e) => {
                            send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e), false, state.snapshot()).await;
                        }
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    let status = if msg.contains("23505") || msg.contains("duplicate") { 409 } else { 500 };
                    let err_text = if status == 409 {
                        "An account with this email already exists.".to_string()
                    } else {
                        msg
                    };
                    send_rpc_reply(&tx, 1, req_id, false, status, json!({}), Some(err_text), false, state.snapshot()).await;
                }
            }
        }
        OP_AUTH_ME => {
            let Some(req_user) = requester else {
                send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Authentication required.".into()), false, state.snapshot()).await;
                return;
            };
            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            match client
                .query_opt("SELECT id, email, full_name, role FROM users WHERE id = $1 LIMIT 1", &[&req_user.id])
                .await
            {
                Ok(Some(row)) => {
                    let user = AuthUser {
                        id: row.get("id"),
                        email: row.get("email"),
                        full_name: row.get("full_name"),
                        role: row.get("role"),
                    };
                    send_rpc_reply(&tx, 1, req_id, true, 200, json!({ "ok": true, "user": user }), None, false, state.snapshot()).await;
                }
                Ok(None) => {
                    send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("User account not found.".into()), false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                }
            }
        }
        OP_POSTS_LIST => {
            if let Some(ref pres) = env.hcap_chain {
                if let Err(err) =
                    verify_hcap_chain(&state, Some(pres), &client_id.session_hgei, 5, 1).await
                {
                    send_rpc_reply(&tx, 2, req_id, false, 403, json!({}), Some(err), false, state.snapshot()).await;
                    return;
                }
            }
            let q = env.body.get("q").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let category = env.body.get("category").and_then(|v| v.as_str()).unwrap_or("ALL").trim().to_string();
            let page = env.body.get("page").and_then(|v| v.as_i64()).unwrap_or(1).max(1);
            let limit = env.body.get("limit").and_then(|v| v.as_i64()).unwrap_or(9).clamp(1, 50);
            let offset = (page - 1) * limit;
            let include_drafts = env.body.get("includeDrafts").and_then(|v| v.as_bool()).unwrap_or(false)
                && requester.as_ref().map(|u| u.role == "admin").unwrap_or(false);

            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 2, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };

            let mut conditions: Vec<String> = Vec::new();
            let mut param_strings: Vec<String> = Vec::new();

            if !include_drafts {
                conditions.push("p.published = true".to_string());
            }
            if !category.is_empty() && !category.eq_ignore_ascii_case("ALL") {
                param_strings.push(category);
                conditions.push(format!("p.category = ${}", param_strings.len()));
            }
            if !q.is_empty() {
                param_strings.push(format!("%{q}%"));
                let idx = param_strings.len();
                conditions.push(format!(
                    "(p.title ILIKE ${idx} OR p.excerpt ILIKE ${idx} OR p.content ILIKE ${idx})"
                ));
            }
            let where_sql = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };

            let count_params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = param_strings
                .iter()
                .map(|s| s as &(dyn tokio_postgres::types::ToSql + Sync))
                .collect();

            let total: i64 = match client
                .query_one(&format!("SELECT COUNT(*)::bigint FROM posts p {where_sql}"), &count_params)
                .await
            {
                Ok(r) => r.get(0),
                Err(e) => {
                    send_rpc_reply(&tx, 2, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };

            let limit_idx = param_strings.len() + 1;
            let offset_idx = param_strings.len() + 2;
            let mut list_params = count_params;
            list_params.push(&limit);
            list_params.push(&offset);

            let posts_sql = format!(
                "SELECT p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category,
                        p.published, p.extra_fields, p.created_at, p.updated_at,
                        u.full_name AS author_name, u.email AS author_email
                 FROM posts p
                 JOIN users u ON u.id = p.author_id
                 {where_sql}
                 ORDER BY p.created_at DESC, p.id DESC
                 LIMIT ${limit_idx} OFFSET ${offset_idx}"
            );

            let posts = match client.query(&posts_sql, &list_params).await {
                Ok(rows) => rows.iter().map(row_to_post).collect::<Vec<_>>(),
                Err(e) => {
                    send_rpc_reply(&tx, 2, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };

            let cat_sql = if include_drafts {
                "SELECT DISTINCT category FROM posts ORDER BY category ASC"
            } else {
                "SELECT DISTINCT category FROM posts WHERE published = true ORDER BY category ASC"
            };
            let categories: Vec<String> = match client.query(cat_sql, &[]).await {
                Ok(rows) => rows.into_iter().map(|r| r.get::<_, String>(0)).collect(),
                Err(_) => Vec::new(),
            };

            let total_pages = ((total + limit - 1) / limit).max(1);
            send_rpc_reply(
                &tx,
                2,
                req_id,
                true,
                200,
                json!({
                    "ok": true,
                    "posts": posts,
                    "categories": categories,
                    "pagination": {
                        "page": page,
                        "limit": limit,
                        "total": total,
                        "totalPages": total_pages
                    }
                }),
                None,
                false,
                state.snapshot(),
            )
            .await;
        }
        OP_POSTS_GET => {
            let raw = env.body.get("slugOrId").and_then(|v| v.as_str()).unwrap_or("").trim();
            let is_admin = requester.as_ref().map(|u| u.role == "admin").unwrap_or(false);
            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 2, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            let pub_clause = if is_admin { "" } else { "AND p.published = true" };
            let row_res = if let Ok(id_num) = raw.parse::<i32>() {
                client
                    .query_opt(
                        &format!(
                            "SELECT p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category,
                                    p.published, p.extra_fields, p.created_at, p.updated_at,
                                    u.full_name AS author_name, u.email AS author_email
                             FROM posts p JOIN users u ON u.id = p.author_id
                             WHERE p.id = $1 {pub_clause} LIMIT 1"
                        ),
                        &[&id_num],
                    )
                    .await
            } else {
                client
                    .query_opt(
                        &format!(
                            "SELECT p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category,
                                    p.published, p.extra_fields, p.created_at, p.updated_at,
                                    u.full_name AS author_name, u.email AS author_email
                             FROM posts p JOIN users u ON u.id = p.author_id
                             WHERE p.slug = $1 {pub_clause} LIMIT 1"
                        ),
                        &[&raw],
                    )
                    .await
            };
            match row_res {
                Ok(Some(row)) => {
                    send_rpc_reply(&tx, 2, req_id, true, 200, json!({ "ok": true, "post": row_to_post(&row) }), None, false, state.snapshot()).await;
                }
                Ok(None) => {
                    send_rpc_reply(&tx, 2, req_id, false, 404, json!({}), Some("Post not found.".into()), false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 2, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                }
            }
        }
        OP_POSTS_CREATE => {
            if let Err(err) = verify_hcap_chain(
                &state,
                env.hcap_chain.as_ref(),
                &client_id.session_hgei,
                OP_POSTS_CREATE as u32,
                10,
            )
            .await
            {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some(err), false, state.snapshot()).await;
                return;
            }
            let Some(user) = requester else {
                send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Authentication required. Please sign in.".into()), false, state.snapshot()).await;
                return;
            };
            if user.role != "admin" {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some("Admin privileges required to publish or manage posts.".into()), false, state.snapshot()).await;
                return;
            }
            let validated = match validate_post_input(&env.body) {
                Ok(v) => v,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some(e), false, state.snapshot()).await;
                    return;
                }
            };

            // Real FLIP Idempotency Enforcement (`flip_key != 0`):
            // - ExecuteFirstTime (status 1) inserts once into PostgreSQL and publishes to flip_cache.
            // - CoalescedInFlight (status 2) / ReplayedCached (status 3) awaits/returns the cached post with ZERO duplicate rows!
            let mut in_flight_tx: Option<watch::Sender<Option<Result<BlogPost, String>>>> = None;
            if flip_key != 0 {
                #[allow(clippy::large_enum_variant)]
                enum Lookup {
                    ProceedAsLeader(watch::Sender<Option<Result<BlogPost, String>>>),
                    WaitInFlight(watch::Receiver<Option<Result<BlogPost, String>>>),
                    Cached(BlogPost),
                }
                let lookup = {
                    let mut cache = state.flip_cache.lock().await;
                    match cache.get(&flip_key) {
                        Some(FlipCacheEntry::Completed(post)) => Lookup::Cached(post.clone()),
                        Some(FlipCacheEntry::InFlight(rx)) => Lookup::WaitInFlight(rx.clone()),
                        None if flip_status == 2 || flip_status == 3 => {
                            // Edge case: session FLIP gatekeeper coalesced before cache populated
                            let (w_tx, w_rx) = watch::channel(None);
                            cache.insert(flip_key, FlipCacheEntry::InFlight(w_rx));
                            Lookup::ProceedAsLeader(w_tx)
                        }
                        None => {
                            let (w_tx, w_rx) = watch::channel(None);
                            cache.insert(flip_key, FlipCacheEntry::InFlight(w_rx));
                            Lookup::ProceedAsLeader(w_tx)
                        }
                    }
                };

                match lookup {
                    Lookup::Cached(post) => {
                        state.telemetry.flip_deduplicated.fetch_add(1, Ordering::Relaxed);
                        state.broadcast_telemetry();
                        send_rpc_reply(&tx, 1, req_id, true, 200, json!({ "ok": true, "post": post, "flipDeduplicated": true }), None, true, state.snapshot()).await;
                        return;
                    }
                    Lookup::WaitInFlight(mut rx) => {
                        state.telemetry.flip_deduplicated.fetch_add(1, Ordering::Relaxed);
                        state.broadcast_telemetry();
                        loop {
                            let current = rx.borrow().clone();
                            if let Some(res) = current {
                                match res {
                                    Ok(post) => {
                                        send_rpc_reply(&tx, 1, req_id, true, 200, json!({ "ok": true, "post": post, "flipDeduplicated": true }), None, true, state.snapshot()).await;
                                    }
                                    Err(e) => {
                                        send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e), true, state.snapshot()).await;
                                    }
                                }
                                return;
                            }
                            if rx.changed().await.is_err() {
                                send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some("FLIP leader aborted".into()), true, state.snapshot()).await;
                                return;
                            }
                        }
                    }
                    Lookup::ProceedAsLeader(w_tx) => {
                        in_flight_tx = Some(w_tx);
                    }
                }
            }

            let slug = slugify(&validated.title);
            let insert_result: Result<BlogPost, String> = async {
                let client = state.pool.get().await.map_err(|e| e.to_string())?;
                let row = client
                    .query_one(
                        "INSERT INTO posts (author_id, title, slug, excerpt, content, category, published, extra_fields)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                         RETURNING id, author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at",
                        &[
                            &user.id,
                            &validated.title,
                            &slug,
                            &validated.excerpt,
                            &validated.content,
                            &validated.category,
                            &validated.published,
                            &validated.extra_fields,
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let mut post = row_to_post(&row);
                post.author_name = Some(user.full_name.clone());
                post.author_email = Some(user.email.clone());
                Ok(post)
            }
            .await;

            if flip_key != 0 {
                let mut cache = state.flip_cache.lock().await;
                match &insert_result {
                    Ok(post) => {
                        cache.insert(flip_key, FlipCacheEntry::Completed(post.clone()));
                    }
                    Err(_) => {
                        cache.remove(&flip_key);
                    }
                }
            }
            if let Some(w_tx) = in_flight_tx {
                let _ = w_tx.send(Some(insert_result.clone()));
            }

            match insert_result {
                Ok(post) => {
                    if post.published {
                        let _ = state.events_tx.send(LiveEvent {
                            event_type: "POST_PUBLISHED".to_string(),
                            post: Some(post.clone()),
                            post_id: None,
                            published: None,
                        });
                    }
                    send_rpc_reply(&tx, 1, req_id, true, 201, json!({ "ok": true, "post": post, "flipDeduplicated": false }), None, false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e), false, state.snapshot()).await;
                }
            }
        }
        OP_POSTS_UPDATE => {
            if let Err(err) = verify_hcap_chain(
                &state,
                env.hcap_chain.as_ref(),
                &client_id.session_hgei,
                OP_POSTS_UPDATE as u32,
                10,
            )
            .await
            {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some(err), false, state.snapshot()).await;
                return;
            }
            let Some(user) = requester else {
                send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Authentication required.".into()), false, state.snapshot()).await;
                return;
            };
            if user.role != "admin" {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some("Admin privileges required.".into()), false, state.snapshot()).await;
                return;
            }
            let Some(id) = env.body.get("id").and_then(|v| v.as_i64()).filter(|&n| n > 0).map(|n| n as i32) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Invalid post ID.".into()), false, state.snapshot()).await;
                return;
            };
            let validated = match validate_post_input(&env.body) {
                Ok(v) => v,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some(e), false, state.snapshot()).await;
                    return;
                }
            };
            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            match client
                .query_opt(
                    "UPDATE posts
                     SET title = $1, excerpt = $2, content = $3, category = $4, published = $5,
                         extra_fields = $6, updated_at = NOW()
                     WHERE id = $7
                     RETURNING id, author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at",
                    &[
                        &validated.title,
                        &validated.excerpt,
                        &validated.content,
                        &validated.category,
                        &validated.published,
                        &validated.extra_fields,
                        &id,
                    ],
                )
                .await
            {
                Ok(Some(row)) => {
                    let mut post = row_to_post(&row);
                    post.author_name = Some(user.full_name.clone());
                    post.author_email = Some(user.email.clone());
                    if post.published {
                        let _ = state.events_tx.send(LiveEvent {
                            event_type: "POST_UPDATED".to_string(),
                            post: Some(post.clone()),
                            post_id: None,
                            published: None,
                        });
                    } else {
                        let _ = state.events_tx.send(LiveEvent {
                            event_type: "POST_UPDATED".to_string(),
                            post: None,
                            post_id: Some(post.id),
                            published: Some(false),
                        });
                    }
                    send_rpc_reply(&tx, 1, req_id, true, 200, json!({ "ok": true, "post": post }), None, false, state.snapshot()).await;
                }
                Ok(None) => {
                    send_rpc_reply(&tx, 1, req_id, false, 404, json!({}), Some("Post not found.".into()), false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                }
            }
        }
        OP_POSTS_DELETE => {
            if let Err(err) = verify_hcap_chain(
                &state,
                env.hcap_chain.as_ref(),
                &client_id.session_hgei,
                OP_POSTS_DELETE as u32,
                25,
            )
            .await
            {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some(err), false, state.snapshot()).await;
                return;
            }
            let Some(user) = requester else {
                send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Authentication required.".into()), false, state.snapshot()).await;
                return;
            };
            if user.role != "admin" {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some("Admin privileges required.".into()), false, state.snapshot()).await;
                return;
            }
            let Some(id) = env.body.get("id").and_then(|v| v.as_i64()).filter(|&n| n > 0).map(|n| n as i32) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Invalid post ID.".into()), false, state.snapshot()).await;
                return;
            };
            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            match client
                .query_opt("DELETE FROM posts WHERE id = $1 RETURNING id", &[&id])
                .await
            {
                Ok(Some(_)) => {
                    let _ = state.events_tx.send(LiveEvent {
                        event_type: "POST_DELETED".to_string(),
                        post: None,
                        post_id: Some(id),
                        published: None,
                    });
                    send_rpc_reply(&tx, 1, req_id, true, 200, json!({ "ok": true, "deletedId": id }), None, false, state.snapshot()).await;
                }
                Ok(None) => {
                    send_rpc_reply(&tx, 1, req_id, false, 404, json!({}), Some("Post not found.".into()), false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                }
            }
        }
        OP_POSTS_BULK_EXPORT => {
            // Stream 50 MiB deterministically in 64 KiB P3 encrypted HES chunks.
            // Because P3 uses bounded channel depth 4 and writer uses `select! { biased; P0 > P1 > P2 > P3 }`,
            // P0 urgent probes preempt P3 bulk chunks immediately with zero HoL blocking!
            let requested_mb = env.body.get("mb").and_then(|v| v.as_u64()).filter(|&m| (1..=100).contains(&m));
            let target_bytes = requested_mb
                .map(|m| (m as usize) * 1024 * 1024)
                .unwrap_or(BULK_EXPORT_TARGET_BYTES);

            // Deterministic 64 KiB slice built from real PostgreSQL sample rows
            let mut seed_unit = Vec::with_capacity(BULK_CHUNK_BYTES);
            if let Ok(client) = state.pool.get().await {
                if let Ok(rows) = client
                    .query(
                        "SELECT id, author_id, title, slug, excerpt, content, category, published, extra_fields, created_at, updated_at
                         FROM posts WHERE published = true ORDER BY created_at DESC, id DESC LIMIT 120",
                        &[],
                    )
                    .await
                {
                    for row in rows {
                        let post = row_to_post(&row);
                        if let Ok(s) = serde_json::to_vec(&post) {
                            seed_unit.extend_from_slice(&s);
                            seed_unit.push(b'\n');
                        }
                        if seed_unit.len() >= BULK_CHUNK_BYTES {
                            break;
                        }
                    }
                }
            }
            if seed_unit.is_empty() {
                seed_unit.extend_from_slice(br#"{"ok":true,"title":"HyperII P3 Bulk Export Record"}\n"#);
            }
            while seed_unit.len() < BULK_CHUNK_BYTES {
                let copy_len = (BULK_CHUNK_BYTES - seed_unit.len()).min(seed_unit.len());
                seed_unit.extend_from_within(..copy_len);
            }
            seed_unit.truncate(BULK_CHUNK_BYTES);

            let mut remaining = target_bytes;
            while remaining > 0 {
                let chunk_len = remaining.min(BULK_CHUNK_BYTES);
                remaining -= chunk_len;
                let done_flag: u8 = if remaining == 0 { 1 } else { 0 };

                let mut payload = Vec::with_capacity(5 + chunk_len);
                payload.extend_from_slice(&req_id.to_le_bytes());
                payload.push(done_flag);
                payload.extend_from_slice(&seed_unit[..chunk_len]);

                if !tx.send(3, OP_BULK_CHUNK, payload).await {
                    return;
                }
                // Cooperatively yield so P0/P1 tasks can run and preempt P3
                tokio::task::yield_now().await;
            }
        }
        OP_HCAP_REVOKE => {
            if let Err(err) = verify_hcap_chain(
                &state,
                env.hcap_chain.as_ref(),
                &client_id.session_hgei,
                OP_HCAP_REVOKE as u32,
                5,
            )
            .await
            {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some(err), false, state.snapshot()).await;
                return;
            }
            let Some(user) = requester else {
                send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Authentication required.".into()), false, state.snapshot()).await;
                return;
            };
            if user.role != "admin" {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some("Admin privileges required to revoke capabilities.".into()), false, state.snapshot()).await;
                return;
            }
            let Some(tid_hex) = env.body.get("tokenIdHex").and_then(|v| v.as_str()) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("tokenIdHex (32 hex chars / 16B) is required.".into()), false, state.snapshot()).await;
                return;
            };
            let tid = match decode_hex_fixed::<16>(tid_hex, "tokenIdHex") {
                Ok(t) => t,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some(e), false, state.snapshot()).await;
                    return;
                }
            };
            state.ccbf.write().await.insert_revoked(tid);
            info!(
                "HCAP_REVOKED_CCBF token_id={} by_admin={} session_hgei={}",
                to_hex(&tid),
                user.email,
                client_id.session_hgei.to_bech32m()
            );
            send_rpc_reply(
                &tx,
                1,
                req_id,
                true,
                200,
                json!({
                    "ok": true,
                    "revokedTokenIdHex": to_hex(&tid),
                    "ccbfFilterBytes": 512
                }),
                None,
                false,
                state.snapshot(),
            )
            .await;
        }
        OP_AI_PROCESS_SUBMISSION => {
            let submission = env
                .body
                .get("submission")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if submission.is_empty() {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("submission text is required.".into()), false, state.snapshot()).await;
                return;
            }
            let sanitize_policy = env
                .body
                .get("sanitizePolicy")
                .and_then(|v| v.as_str())
                .unwrap_or("none");

            // Wire-level AI Taint Tracking (`ADR-014`): wrap untrusted external text with caller's verified HGEI provenance
            let tainted = Tainted::new_untrusted(submission, client_id.session_hgei);
            let sink_result = if sanitize_policy == "strict_alnum" {
                tainted
                    .sanitize_with(|s| {
                        !s.is_empty()
                            && s.len() <= 64
                            && s.chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    })
                    .and_then(Tainted::into_trusted_sink)
            } else {
                tainted.into_trusted_sink()
            };

            match sink_result {
                Ok(clean_token) => {
                    send_rpc_reply(
                        &tx,
                        1,
                        req_id,
                        true,
                        200,
                        json!({
                            "ok": true,
                            "sanitizedValue": clean_token,
                            "provenanceHgei": client_id.session_hgei.to_bech32m(),
                            "policy": "strict_alnum"
                        }),
                        None,
                        false,
                        state.snapshot(),
                    )
                    .await;
                }
                Err(cat) => {
                    state.telemetry.taint_blocked.fetch_add(1, Ordering::Relaxed);
                    state.broadcast_telemetry();
                    let code = cat as u8;
                    warn!(
                        "AI_TAINT_BLOCKED code=0x{code:02x} category={:?} provenance_hgei={} op_id={}",
                        cat,
                        client_id.session_hgei.to_bech32m(),
                        OP_AI_PROCESS_SUBMISSION
                    );
                    send_rpc_reply(
                        &tx,
                        1,
                        req_id,
                        false,
                        403,
                        json!({
                            "ok": false,
                            "errorCode": format!("0x{code:02x}"),
                            "category": "TaintPolicyViolation",
                            "provenanceHgei": client_id.session_hgei.to_bech32m()
                        }),
                        Some(format!(
                            "TAINT_POLICY_VIOLATION (0x{code:02x}): Unsanitized Tainted<String> from {} blocked before privileged editorial sink",
                            client_id.session_hgei.to_bech32m()
                        )),
                        false,
                        state.snapshot(),
                    )
                    .await;
                }
            }
        }
        OP_AI_MODERATE_DELETE => {
            let Some(target_post_id) = env
                .body
                .get("targetPostId")
                .and_then(|v| v.as_i64())
                .filter(|&n| n > 0 && n <= i32::MAX as i64)
                .map(|n| n as i32)
            else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("Valid positive targetPostId is required.".into()), false, state.snapshot()).await;
                return;
            };
            let nonce = match env
                .body
                .get("nonceHex")
                .and_then(|v| v.as_str())
                .map(|s| decode_hex_fixed::<16>(s, "nonceHex"))
            {
                Some(Ok(n)) => n,
                _ => {
                    let r = random_bytes_32().unwrap_or([0xA5u8; 32]);
                    let mut n = [0u8; 16];
                    n.copy_from_slice(&r[0..16]);
                    n
                }
            };
            let expected_msg_id =
                compute_hitl_committed_msg_id(&nonce, OP_AI_MODERATE_DELETE as u32, target_post_id);
            let human_sig: Option<[u8; 64]> = match env
                .body
                .get("humanHitlSigHex")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                Some(hex_str) => decode_hex_fixed::<64>(hex_str, "humanHitlSigHex").ok(),
                None => None,
            };

            let approver_pk = *state.human_approver_pk.read().await;
            if let Err(cat) = verify_ai_human_hitl_gate(
                true,
                &approver_pk,
                &expected_msg_id,
                OP_AI_MODERATE_DELETE as u32,
                human_sig.as_ref(),
            ) {
                state.telemetry.hitl_blocked.fetch_add(1, Ordering::Relaxed);
                state.broadcast_telemetry();
                let code = cat as u8;
                warn!(
                    "AI_HITL_BLOCKED code=0x{code:02x} category={:?} op_id={} target_post_id={} expected_msg_id={} session_hgei={}",
                    cat,
                    OP_AI_MODERATE_DELETE,
                    target_post_id,
                    to_hex(&expected_msg_id),
                    client_id.session_hgei.to_bech32m()
                );
                let label = if cat == CanonicalErrorCategory::HumanApprovalRequired {
                    "HumanApprovalRequired"
                } else {
                    "PermissionDenied"
                };
                send_rpc_reply(
                    &tx,
                    1,
                    req_id,
                    false,
                    403,
                    json!({
                        "ok": false,
                        "errorCode": format!("0x{code:02x}"),
                        "category": label,
                        "opId": OP_AI_MODERATE_DELETE,
                        "targetPostId": target_post_id,
                        "nonceHex": to_hex(&nonce),
                        "expectedMsgIdHex": to_hex(&expected_msg_id)
                    }),
                    Some(format!(
                        "HUMAN_APPROVAL_REQUIRED (0x{code:02x}): @ai_tool OP_AI_MODERATE_DELETE (target_post_id={target_post_id}) blocked â€” missing or invalid HUMAN_ENCLAVE_SIGNATURE over committed msg_id={}",
                        to_hex(&expected_msg_id)
                    )),
                    false,
                    state.snapshot(),
                )
                .await;
                return;
            }

            let dry_run = env.body.get("dryRun").and_then(|v| v.as_bool()).unwrap_or(false);
            if dry_run {
                info!(
                    "AI_HITL_VERIFIED dry_run=true op_id={} target_post_id={} msg_id={}",
                    OP_AI_MODERATE_DELETE,
                    target_post_id,
                    to_hex(&expected_msg_id)
                );
                send_rpc_reply(
                    &tx,
                    1,
                    req_id,
                    true,
                    200,
                    json!({
                        "ok": true,
                        "hitlVerified": true,
                        "dryRun": true,
                        "targetPostId": target_post_id,
                        "committedMsgIdHex": to_hex(&expected_msg_id)
                    }),
                    None,
                    false,
                    state.snapshot(),
                )
                .await;
                return;
            }

            let client = match state.pool.get().await {
                Ok(c) => c,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                    return;
                }
            };
            match client
                .query_opt("DELETE FROM posts WHERE id = $1 RETURNING id, title", &[&target_post_id])
                .await
            {
                Ok(Some(row)) => {
                    let deleted_id: i32 = row.get("id");
                    let deleted_title: String = row.get("title");
                    let _ = state.events_tx.send(LiveEvent {
                        event_type: "POST_DELETED".to_string(),
                        post: None,
                        post_id: Some(deleted_id),
                        published: None,
                    });
                    info!(
                        "AI_HITL_APPROVED_DELETE op_id={} target_post_id={} msg_id={}",
                        OP_AI_MODERATE_DELETE,
                        deleted_id,
                        to_hex(&expected_msg_id)
                    );
                    send_rpc_reply(
                        &tx,
                        1,
                        req_id,
                        true,
                        200,
                        json!({
                            "ok": true,
                            "hitlVerified": true,
                            "deletedId": deleted_id,
                            "deletedTitle": deleted_title,
                            "committedMsgIdHex": to_hex(&expected_msg_id)
                        }),
                        None,
                        false,
                        state.snapshot(),
                    )
                    .await;
                }
                Ok(None) => {
                    send_rpc_reply(&tx, 1, req_id, false, 404, json!({}), Some("Post not found.".into()), false, state.snapshot()).await;
                }
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 500, json!({}), Some(e.to_string()), false, state.snapshot()).await;
                }
            }
        }
        OP_ADMIN_REGISTER_ENCLAVE_PK => {
            if let Err(err) = verify_hcap_chain(
                &state,
                env.hcap_chain.as_ref(),
                &client_id.session_hgei,
                OP_ADMIN_REGISTER_ENCLAVE_PK as u32,
                1,
            )
            .await
            {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some(err), false, state.snapshot()).await;
                return;
            }
            let Some(user) = requester else {
                send_rpc_reply(&tx, 1, req_id, false, 401, json!({}), Some("Authentication required.".into()), false, state.snapshot()).await;
                return;
            };
            if user.role != "admin" {
                send_rpc_reply(&tx, 1, req_id, false, 403, json!({}), Some("Admin privileges required.".into()), false, state.snapshot()).await;
                return;
            }
            let Some(pk_hex) = env.body.get("humanApproverPkHex").and_then(|v| v.as_str()) else {
                send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some("humanApproverPkHex (64 hex chars / 32B) is required.".into()), false, state.snapshot()).await;
                return;
            };
            let pk = match decode_hex_fixed::<32>(pk_hex, "humanApproverPkHex") {
                Ok(p) => p,
                Err(e) => {
                    send_rpc_reply(&tx, 1, req_id, false, 400, json!({}), Some(e), false, state.snapshot()).await;
                    return;
                }
            };
            *state.human_approver_pk.write().await = pk;
            info!(
                "ADMIN_ENCLAVE_PK_REGISTERED admin={} approver_pk={} session_hgei={}",
                user.email,
                to_hex(&pk),
                client_id.session_hgei.to_bech32m()
            );
            send_rpc_reply(
                &tx,
                1,
                req_id,
                true,
                200,
                json!({ "ok": true, "humanApproverPkHex": to_hex(&pk) }),
                None,
                false,
                state.snapshot(),
            )
            .await;
        }
        _ => {
            send_rpc_reply(
                &tx,
                traffic_class.min(2),
                req_id,
                false,
                404,
                json!({}),
                Some(format!("Unknown HyperII HES op_id: {op_id}")),
                false,
                state.snapshot(),
            )
            .await;
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let _ = rustls::crypto::ring::default_provider().install_default();

    let bind_host = std::env::var("BIND_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("HYPERII_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000);
    let tls_enabled = std::env::var("TLS_ENABLED")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(true);
    let cert_path = PathBuf::from(
        std::env::var("TLS_CERT_PATH").unwrap_or_else(|_| "/app/certs/server.crt".to_string()),
    );
    let key_path = PathBuf::from(
        std::env::var("TLS_KEY_PATH").unwrap_or_else(|_| "/app/certs/server.key".to_string()),
    );
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@127.0.0.1:5433/standarddispatch".to_string());
    let jwt_secret = std::env::var("JWT_SECRET")
        .unwrap_or_else(|_| "standarddispatch-jwt-secret-2026".to_string());

    let pg_cfg = parse_database_url(&database_url);
    let pool = pg_cfg
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("Failed to create PostgreSQL pool");

    // Wait cleanly for PostgreSQL readiness on boot
    for attempt in 1..=15 {
        match pool.get().await {
            Ok(client) => {
                if client.simple_query("SELECT 1").await.is_ok() {
                    info!("Connected to PostgreSQL 18 on attempt {attempt}");
                    break;
                }
            }
            Err(e) => {
                warn!("Waiting for PostgreSQL (attempt {attempt}/15): {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    let service_hgei = HgeiV3::from_inception_bytes(b"standarddispatch-hyperii-v3-server-root");
    let server_hgei = service_hgei.to_bech32m();
    let issuer_sk = blake3_derive_key(
        "standarddispatch.hyperii.v3.hcap_issuer_sk",
        jwt_secret.as_bytes(),
    );
    let issuer_pk = DomainContext::HcapCapabilityToken.derive_public_key(&issuer_sk);
    // Locked default enclave public key (secret key is never exposed to clients or attacker scripts);
    // authenticated Admin browsers register their own browser-isolated enclave public key on login.
    let default_enclave_sk = random_bytes_32().unwrap_or([0xE7u8; 32]);
    let default_approver_pk = DomainContext::HrsOpReceipt.derive_public_key(&default_enclave_sk);

    let (events_tx, _) = broadcast::channel(256);
    let (telemetry_tx, _) = broadcast::channel(128);

    let state = Arc::new(AppState {
        pool,
        jwt_secret,
        service_hgei,
        server_hgei: server_hgei.clone(),
        issuer_sk,
        issuer_pk,
        ccbf: RwLock::new(CascadingBloomFilter::new()),
        human_approver_pk: RwLock::new(default_approver_pk),
        telemetry: TelemetryCounters::default(),
        events_tx,
        telemetry_tx,
        flip_cache: Mutex::new(HashMap::new()),
        next_dcid: AtomicU64::new(1000),
    });

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderName::from_static("x-idempotency-key"),
        ])
        .allow_credentials(false);

    let app = Router::new()
        .route("/api/hyperii/health", get(http_health))
        .route("/api/hyperii/telemetry", get(http_telemetry))
        .route("/metrics/security", get(http_security_metrics))
        .route("/hyperii", get(ws_handler))
        .layer(cors)
        .layer(axum::middleware::map_response(
            |mut resp: axum::response::Response| async move {
                resp.headers_mut().insert(
                    axum::http::HeaderName::from_static("x-hyperii-protocol"),
                    HeaderValue::from_static("HyperII/3.0"),
                );
                resp
            },
        ))
        .with_state(state);

    let addr: SocketAddr = format!("{bind_host}:{port}")
        .parse()
        .expect("Invalid bind address");

    if tls_enabled && cert_path.exists() && key_path.exists() {
        let tls_cfg = RustlsConfig::from_pem_file(&cert_path, &key_path)
            .await
            .expect("Failed to load TLS certificate/key");
        info!(
            "[StandardDispatch] HyperII v3.0 Post-Quantum Backend listening on https://{addr} (WSS tunnel: wss://{addr}/hyperii, HGEI={server_hgei})"
        );
        axum_server::bind_rustls(addr, tls_cfg)
            .serve(app.into_make_service())
            .await
            .expect("HyperII TLS server failed");
    } else {
        info!(
            "[StandardDispatch] HyperII v3.0 Post-Quantum Backend listening on http://{addr} (WS tunnel: ws://{addr}/hyperii, HGEI={server_hgei})"
        );
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("Failed to bind TCP listener");
        axum::serve(listener, app)
            .await
            .expect("HyperII HTTP server failed");
    }
}
