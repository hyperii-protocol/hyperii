#![forbid(unsafe_code)]
//! Editorial story CRUD, FLIP idempotent publishing, O(1) CCBF revocation, and OOM-safe P3 streaming exports.

use std::sync::atomic::Ordering;

use chrono::Utc;
use serde_json::{json, Value};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::db::post_repo::{self, PostListFilter, PostWriteInput};
use crate::error::AppError;
use crate::handlers::auth::require_admin;
use crate::models::{LiveEvent, PostRecord, RpcEnvelope, VerifiedClientIdentity};
use crate::security::hcap::verify_hcap_chain;
use crate::security::{decode_hex_fixed, to_hex, verify_session_jwt};
use crate::state::{AppState, FlipCacheEntry};
use crate::transport::opcodes::*;
use crate::transport::PriorityTx;

/// Default target size for the OOM-safe P3 bulk streaming export (~50 MiB).
const DEFAULT_STREAM_EXPORT_BYTES: usize = 50 * 1024 * 1024;
const MIN_STREAM_EXPORT_BYTES: usize = 64 * 1024;
const MAX_STREAM_EXPORT_BYTES: usize = 64 * 1024 * 1024;
/// Target payload size per encrypted P3 `OP_BULK_CHUNK` frame (~60 KiB).
const STREAM_CHUNK_TARGET_BYTES: usize = 60 * 1024;

fn parse_post_write_input(body: &Value) -> Result<PostWriteInput, AppError> {
    let title = body
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let raw_excerpt = body
        .get("excerpt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let content = body
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let category = body
        .get("category")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("General")
        .to_string();

    if title.len() < 3 {
        return Err(AppError::bad_request(
            "Title must be at least 3 characters long.",
        ));
    }
    if content.len() < 20 {
        return Err(AppError::bad_request(
            "Content must be at least 20 characters long.",
        ));
    }
    let excerpt = if raw_excerpt.is_empty() {
        let preview: String = content.chars().take(180).collect();
        preview.trim().to_string()
    } else {
        raw_excerpt
    };

    let tags: Vec<String> = match body.get("tags") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .take(10)
            .collect(),
        Some(Value::String(csv)) => csv
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .take(10)
            .collect(),
        _ => Vec::new(),
    };

    let published = body
        .get("published")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let metadata = match body.get("metadata") {
        Some(val) if val.is_object() => val.clone(),
        _ => json!({}),
    };

    Ok(PostWriteInput {
        title,
        category,
        tags,
        excerpt,
        content,
        published,
        metadata,
    })
}

/// `OP_POSTS_LIST (8)`: Paginated story feed with optional `HCapTokenV3` delegation enforcement.
pub async fn handle_list_posts(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    // If the caller presents an `HCapTokenV3` chain (e.g., an offline-delegated read-only child token),
    // strictly validate the full chain, session HoK binding, op=8 scope, and O(1) CCBF status.
    if env.hcap_chain.is_some() {
        verify_hcap_chain(
            state,
            env.hcap_chain.as_ref(),
            &client.session_hgei,
            OP_POSTS_LIST as u32,
            1,
        )
        .await?;
    }

    let viewer = verify_session_jwt(env.token.as_deref(), &state.jwt_secret);
    let is_admin = viewer.as_ref().is_some_and(|u| u.role == "admin");
    let include_drafts = is_admin
        && env
            .body
            .get("includeDrafts")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let page = env
        .body
        .get("page")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(1);
    let limit = env
        .body
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(9)
        .clamp(1, 50);

    let filter = PostListFilter {
        q: env
            .body
            .get("q")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        category: env
            .body
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("ALL")
            .to_string(),
        tag: env
            .body
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        sort: env
            .body
            .get("sort")
            .and_then(Value::as_str)
            .unwrap_or("newest")
            .to_string(),
        page,
        limit,
        include_drafts,
        viewer_user_id: viewer.as_ref().map(|u| u.id),
    };

    let result = post_repo::list_posts(&state.pool, &filter).await?;
    let total_pages = ((result.total + limit - 1) / limit).max(1);

    Ok((
        200,
        json!({
            "ok": true,
            "posts": result.posts,
            "categories": result.categories,
            "tags": result.tags,
            "pagination": {
                "page": page,
                "limit": limit,
                "total": result.total,
                "totalPages": total_pages
            }
        }),
    ))
}

/// `OP_POSTS_GET (9)`: Fetch a single story by ID or slug and increment view count on published reads.
pub async fn handle_get_post(state: &AppState, env: &RpcEnvelope) -> Result<(u16, Value), AppError> {
    let viewer = verify_session_jwt(env.token.as_deref(), &state.jwt_secret);
    let is_admin = viewer.as_ref().is_some_and(|u| u.role == "admin");

    let slug_or_id = env
        .body
        .get("slugOrId")
        .or_else(|| env.body.get("id"))
        .or_else(|| env.body.get("slug"))
        .and_then(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .ok_or_else(|| AppError::bad_request("Missing slugOrId parameter."))?;

    let post = post_repo::find_by_slug_or_id(
        &state.pool,
        &slug_or_id,
        viewer.as_ref().map(|u| u.id),
        is_admin,
        true,
    )
    .await?
    .ok_or_else(|| AppError::not_found("Story not found."))?;

    Ok((200, json!({ "ok": true, "post": post })))
}

/// `OP_POSTS_CREATE (10)`: Admin-only `HCapTokenV3`-authorized story creation with `FLIP` deduplication.
///
/// Coalesces concurrent and sequential retries carrying the same `flip_key` (`idempotency_key`)
/// so a 5x retry storm produces strictly **1** database insert and increments `flip_deduplicated`.
pub async fn handle_create_post(
    state: &AppState,
    client: &VerifiedClientIdentity,
    flip_key: u64,
    flip_status: u8,
    env: &RpcEnvelope,
) -> Result<(u16, Value, bool), AppError> {
    let admin = require_admin(state, env)?;
    verify_hcap_chain(
        state,
        env.hcap_chain.as_ref(),
        &client.session_hgei,
        OP_POSTS_CREATE as u32,
        5,
    )
    .await?;

    let input = parse_post_write_input(&env.body)?;

    // Check FLIP idempotency coalescing cache when a non-zero FLIP key is supplied.
    // Acquires the lock once atomically: either returns a completed cached record,
    // attaches as an in-flight waiter, or registers this worker as the single DB leader.
    let leader_tx: Option<watch::Sender<Option<Result<PostRecord, String>>>> = if flip_key != 0 {
        enum FlipRole {
            Completed(Box<PostRecord>),
            Waiter(watch::Receiver<Option<Result<PostRecord, String>>>),
            Leader(watch::Sender<Option<Result<PostRecord, String>>>),
        }

        let role = {
            let mut cache = state.flip_cache.lock().await;
            match cache.get(&flip_key) {
                Some(FlipCacheEntry::Completed(cached_post)) => {
                    FlipRole::Completed(Box::new(cached_post.clone()))
                }
                Some(FlipCacheEntry::InFlight(rx)) => FlipRole::Waiter(rx.clone()),
                None => {
                    let (tx, rx) = watch::channel(None);
                    cache.insert(flip_key, FlipCacheEntry::InFlight(rx));
                    FlipRole::Leader(tx)
                }
            }
        };

        match role {
            FlipRole::Completed(cached_post) => {
                state
                    .telemetry
                    .flip_deduplicated
                    .fetch_add(1, Ordering::Relaxed);
                state.broadcast_telemetry();
                info!(
                    "FLIP_DEDUPLICATED flip_key={flip_key} post_id={} mode=completed",
                    cached_post.id
                );
                return Ok((200, json!({ "ok": true, "post": cached_post }), true));
            }
            FlipRole::Waiter(mut rx) => {
                let _ = rx.wait_for(|v| v.is_some()).await;
                let result = rx.borrow().clone();
                match result {
                    Some(Ok(cached_post)) => {
                        state
                            .telemetry
                            .flip_deduplicated
                            .fetch_add(1, Ordering::Relaxed);
                        state.broadcast_telemetry();
                        info!(
                            "FLIP_DEDUPLICATED flip_key={flip_key} post_id={} mode=inflight_coalesced",
                            cached_post.id
                        );
                        return Ok((200, json!({ "ok": true, "post": cached_post }), true));
                    }
                    Some(Err(err_msg)) => return Err(AppError::internal(err_msg)),
                    None => return Err(AppError::internal("FLIP coalesced request canceled.")),
                }
            }
            FlipRole::Leader(tx) => Some(tx),
        }
    } else {
        None
    };

    if flip_status == 2 {
        warn!("FLIP wire-layer reported duplicate flip_key={flip_key} without server cache hit");
    }

    match post_repo::create_post(&state.pool, admin.id, &input).await {
        Ok(created) => {
            if let Some(tx) = leader_tx {
                state
                    .flip_cache
                    .lock()
                    .await
                    .insert(flip_key, FlipCacheEntry::Completed(created.clone()));
                let _ = tx.send(Some(Ok(created.clone())));
            }

            if created.published {
                let _ = state.events_tx.send(LiveEvent {
                    event_type: "POST_PUBLISHED".to_string(),
                    post: Some(created.clone()),
                    post_id: Some(created.id),
                    published: Some(true),
                    active_clients: None,
                    timestamp: Utc::now().to_rfc3339(),
                });
            }

            Ok((201, json!({ "ok": true, "post": created }), false))
        }
        Err(err) => {
            if let Some(tx) = leader_tx {
                state.flip_cache.lock().await.remove(&flip_key);
                let _ = tx.send(Some(Err(err.message.clone())));
            }
            Err(err)
        }
    }
}

/// `OP_POSTS_UPDATE (11)`: Admin-only `HCapTokenV3`-authorized story update (supports dynamic `JSONB`).
pub async fn handle_update_post(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let admin = require_admin(state, env)?;
    verify_hcap_chain(
        state,
        env.hcap_chain.as_ref(),
        &client.session_hgei,
        OP_POSTS_UPDATE as u32,
        5,
    )
    .await?;

    let post_id = env
        .body
        .get("id")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .filter(|&id| id > 0)
        .ok_or_else(|| AppError::bad_request("Valid numeric story id is required."))?;

    let input = parse_post_write_input(&env.body)?;
    let updated = post_repo::update_post(&state.pool, post_id, admin.id, &input).await?;

    let _ = state.events_tx.send(LiveEvent {
        event_type: "POST_UPDATED".to_string(),
        post: if updated.published {
            Some(updated.clone())
        } else {
            None
        },
        post_id: Some(updated.id),
        published: Some(updated.published),
        active_clients: None,
        timestamp: Utc::now().to_rfc3339(),
    });

    Ok((200, json!({ "ok": true, "post": updated })))
}

/// `OP_POSTS_DELETE (12)`: Admin-only `HCapTokenV3`-authorized permanent story deletion.
pub async fn handle_delete_post(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let _admin = require_admin(state, env)?;
    verify_hcap_chain(
        state,
        env.hcap_chain.as_ref(),
        &client.session_hgei,
        OP_POSTS_DELETE as u32,
        10,
    )
    .await?;

    let post_id = env
        .body
        .get("id")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .filter(|&id| id > 0)
        .ok_or_else(|| AppError::bad_request("Valid numeric story id is required."))?;

    let deleted_title = post_repo::delete_post(&state.pool, post_id).await?;
    let _ = state.events_tx.send(LiveEvent {
        event_type: "POST_DELETED".to_string(),
        post: None,
        post_id: Some(post_id),
        published: None,
        active_clients: None,
        timestamp: Utc::now().to_rfc3339(),
    });

    Ok((
        200,
        json!({
            "ok": true,
            "deletedId": post_id,
            "deletedTitle": deleted_title
        }),
    ))
}

/// `OP_POSTS_EXPORT_STREAM (13)`: OOM-safe ~50 MiB encrypted P3 Bulk streaming export.
///
/// Streams valid JSON archive chunks (~60 KiB each) over CPCP Priority Class `3` (`OP_BULK_CHUNK`)
/// with explicit `tokio::task::yield_now()` between frames so P0 Control (`OP_HEALTH_GET`) and
/// P1 Realtime RPCs preempt immediately with zero HoL blocking and strictly bounded heap usage
/// inside the `512 MiB` Docker container cap.
pub async fn handle_export_stream(
    state: &AppState,
    tx: &PriorityTx,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let viewer = verify_session_jwt(env.token.as_deref(), &state.jwt_secret);
    let is_admin = viewer.as_ref().is_some_and(|u| u.role == "admin");

    let requested_bytes = env
        .body
        .get("targetBytes")
        .and_then(Value::as_u64)
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_STREAM_EXPORT_BYTES)
        .clamp(MIN_STREAM_EXPORT_BYTES, MAX_STREAM_EXPORT_BYTES);

    let seed_posts = post_repo::list_seed_posts_for_stream(&state.pool, is_admin, 48).await?;
    let serialized_items: Vec<String> = seed_posts
        .iter()
        .filter_map(|p| serde_json::to_string(p).ok())
        .collect();

    if serialized_items.is_empty() {
        return Err(AppError::not_found("No stories available for export."));
    }

    let header = format!(
        "{{\"exportedAt\":\"{}\",\"format\":\"hyperii-p3-stream\",\"targetBytes\":{},\"stories\":[",
        Utc::now().to_rfc3339(),
        requested_bytes
    );
    let trailer = "]}";

    let mut total_bytes_sent: usize = 0;
    let mut seq: u32 = 0;
    let mut buffer = String::with_capacity(STREAM_CHUNK_TARGET_BYTES + 4096);
    buffer.push_str(&header);

    let mut item_idx: usize = 0;
    let mut first_item = true;

    while total_bytes_sent + buffer.len() + trailer.len() < requested_bytes {
        let item = &serialized_items[item_idx % serialized_items.len()];
        if !first_item {
            buffer.push(',');
        }
        first_item = false;
        buffer.push_str(item);
        item_idx += 1;

        if buffer.len() >= STREAM_CHUNK_TARGET_BYTES {
            let chunk_bytes = buffer.as_bytes();
            let frame = encode_bulk_chunk(env.req_id, seq, false, chunk_bytes);
            if !tx.send(3, OP_BULK_CHUNK, frame).await {
                return Err(AppError::internal("Client disconnected during P3 stream."));
            }
            total_bytes_sent += chunk_bytes.len();
            seq = seq.saturating_add(1);
            buffer.clear();
            // Yield cooperatively so higher-priority P0/P1 tasks preempt with zero HoL blocking
            tokio::task::yield_now().await;
        }
    }

    buffer.push_str(trailer);
    let final_bytes = buffer.as_bytes();
    let final_frame = encode_bulk_chunk(env.req_id, seq, true, final_bytes);
    if !tx.send(3, OP_BULK_CHUNK, final_frame).await {
        return Err(AppError::internal("Client disconnected on final P3 chunk."));
    }
    total_bytes_sent += final_bytes.len();
    seq = seq.saturating_add(1);

    Ok((
        200,
        json!({
            "ok": true,
            "filename": "standarddispatch-stories.json",
            "bytes": total_bytes_sent,
            "chunks": seq
        }),
    ))
}

/// Binary wire encoding for `OP_BULK_CHUNK (101)`:
/// `[req_id: u32 LE][seq: u32 LE][flags: u8 (1 = done)][utf8_chunk_bytes...]`
fn encode_bulk_chunk(req_id: u32, seq: u32, done: bool, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + chunk.len());
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.push(if done { 1 } else { 0 });
    out.extend_from_slice(chunk);
    out
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// `OP_POSTS_EXPORT_CSV (14)`: Export stories in RFC-4180 CSV format over encrypted P2 framing.
pub async fn handle_export_csv(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let viewer = verify_session_jwt(env.token.as_deref(), &state.jwt_secret);
    let is_admin = viewer.as_ref().is_some_and(|u| u.role == "admin");
    let posts = post_repo::list_all_for_csv(&state.pool, is_admin).await?;

    let mut csv = String::from(
        "id,title,slug,category,tags,published,views_count,author_name,created_at\n",
    );
    for p in &posts {
        let line = format!(
            "{},{},{},{},{},{},{},{},{}\n",
            p.id,
            csv_escape(&p.title),
            csv_escape(&p.slug),
            csv_escape(&p.category),
            csv_escape(&p.tags.join("|")),
            p.published,
            p.views_count,
            csv_escape(p.author_name.as_deref().unwrap_or("")),
            csv_escape(&p.created_at.to_rfc3339())
        );
        csv.push_str(&line);
    }

    let bytes = csv.len();
    Ok((
        200,
        json!({
            "ok": true,
            "filename": "standarddispatch-stories.csv",
            "csv": csv,
            "bytes": bytes,
            "rowCount": posts.len()
        }),
    ))
}

/// `OP_HCAP_REVOKE (19)`: Instant O(1) `CascadingBloomFilter` (`CCBF`) capability revocation.
pub async fn handle_hcap_revoke(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let _admin = require_admin(state, env)?;
    verify_hcap_chain(
        state,
        env.hcap_chain.as_ref(),
        &client.session_hgei,
        OP_HCAP_REVOKE as u32,
        1,
    )
    .await?;

    let token_id_hex = env
        .body
        .get("tokenIdHex")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::bad_request("Missing tokenIdHex (16-byte capability token ID)."))?;
    let token_id =
        decode_hex_fixed::<16>(token_id_hex, "tokenIdHex").map_err(AppError::bad_request)?;

    state.ccbf.write().await.insert_revoked(token_id);
    info!("HCAP_REVOKED_CCBF token_id={}", to_hex(&token_id));

    Ok((
        200,
        json!({
            "ok": true,
            "revokedTokenIdHex": to_hex(&token_id)
        }),
    ))
}
