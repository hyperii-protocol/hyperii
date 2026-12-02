#![forbid(unsafe_code)]
//! Shared immutable & synchronized application state (`AppState`).
//!
//! Holds the PostgreSQL connection pool, server self-certifying `HgeiV3`, `HCapTokenV3`
//! issuer keys, O(1) `CascadingBloomFilter` revocation set, browser-registered Human Enclave
//! public key, `FLIP` idempotency cache, verified `.hcs` contract metadata, and atomic counters.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use deadpool_postgres::Pool;
use hyperii_crypto::{
    blake3_derive_key, random_bytes_32, CascadingBloomFilter, DomainContext, HgeiV3,
};
use hyperii_hcs::HcsContractAst;
use tokio::sync::{broadcast, watch, Mutex, RwLock};

use crate::models::{LiveEvent, PostRecord, TelemetrySnapshot};

/// In-flight or completed `FLIP` idempotency cache entry coalescing concurrent retries.
#[allow(clippy::large_enum_variant)]
pub enum FlipCacheEntry {
    /// Another worker is currently inserting this `flip_key`; subscribers wait on `watch`.
    InFlight(watch::Receiver<Option<Result<PostRecord, String>>>),
    /// First-time execution succeeded; subsequent retries receive this exact record with zero duplicate inserts.
    Completed(PostRecord),
}

/// Lock-free atomic counters exported via `/metrics/security` and P0 live telemetry pushes.
#[derive(Default)]
pub struct TelemetryCounters {
    pub aead_tag_fail: AtomicU64,
    pub replay_dropped: AtomicU64,
    pub flip_deduplicated: AtomicU64,
    pub hcap_rejected: AtomicU64,
    pub taint_blocked: AtomicU64,
    pub hitl_blocked: AtomicU64,
    pub active_sessions: AtomicU64,
    pub total_frames_sealed: AtomicU64,
    pub total_frames_opened: AtomicU64,
}

/// Central shared state injected into all Axum handlers and active HyperII sessions.
pub struct AppState {
    pub pool: Pool,
    pub jwt_secret: String,
    pub service_hgei: HgeiV3,
    pub server_hgei: String,
    pub issuer_sk: [u8; 32],
    pub issuer_pk: [u8; 32],
    pub ccbf: RwLock<CascadingBloomFilter>,
    /// Public key ONLY of the Human Enclave approver (`human_approver_sk` never touches server memory).
    pub human_approver_pk: RwLock<[u8; 32]>,
    pub contract_ast: HcsContractAst,
    pub contract_schema_id_hex: String,
    pub telemetry: TelemetryCounters,
    pub events_tx: broadcast::Sender<LiveEvent>,
    pub telemetry_tx: broadcast::Sender<TelemetrySnapshot>,
    pub flip_cache: Mutex<HashMap<u64, FlipCacheEntry>>,
    pub next_dcid: AtomicU64,
}

impl AppState {
    /// Construct initialized `AppState` with derived `HgeiV3`, issuer keys, and parsed `.hcs` contract.
    pub fn new(pool: Pool, jwt_secret: String, contract_ast: HcsContractAst) -> Self {
        let service_hgei =
            HgeiV3::from_inception_bytes(b"standarddispatch-hyperii-v3-editorial-service");
        let server_hgei = service_hgei.to_bech32m();

        let issuer_sk = blake3_derive_key(
            "standarddispatch.hyperii.v3.hcap_issuer_sk",
            jwt_secret.as_bytes(),
        );
        let issuer_pk = DomainContext::HcapCapabilityToken.derive_public_key(&issuer_sk);

        // Locked random default enclave key until an authenticated Admin registers their browser enclave PK.
        let default_enclave_sk = random_bytes_32().unwrap_or([0xE7u8; 32]);
        let default_approver_pk = DomainContext::HrsOpReceipt.derive_public_key(&default_enclave_sk);

        let contract_schema_id_hex: String = contract_ast
            .schema_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let (events_tx, _) = broadcast::channel(256);
        let (telemetry_tx, _) = broadcast::channel(128);

        Self {
            pool,
            jwt_secret,
            service_hgei,
            server_hgei,
            issuer_sk,
            issuer_pk,
            ccbf: RwLock::new(CascadingBloomFilter::new()),
            human_approver_pk: RwLock::new(default_approver_pk),
            contract_ast,
            contract_schema_id_hex,
            telemetry: TelemetryCounters::default(),
            events_tx,
            telemetry_tx,
            flip_cache: Mutex::new(HashMap::new()),
            next_dcid: AtomicU64::new(1000),
        }
    }

    /// Capture an atomic snapshot of all protocol security & transport metrics.
    pub fn snapshot(&self) -> TelemetrySnapshot {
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
            contract_schema_id: self.contract_schema_id_hex.clone(),
        }
    }

    /// Fan out updated telemetry to all connected clients over P0 Control frames.
    pub fn broadcast_telemetry(&self) {
        let _ = self.telemetry_tx.send(self.snapshot());
    }
}
