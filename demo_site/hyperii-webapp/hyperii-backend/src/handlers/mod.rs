#![forbid(unsafe_code)]
//! Central RPC dispatcher routing decrypted HyperII `HES-Aligned v3` frames across all 22 opcodes.

pub mod ai_triage;
pub mod auth;
pub mod bookmarks;
pub mod posts;
pub mod stats;

use std::sync::Arc;

use crate::error::AppError;
use crate::models::{RpcEnvelope, VerifiedClientIdentity};
use crate::state::AppState;
use crate::transport::opcodes::*;
use crate::transport::PriorityTx;

/// Dispatch a single decrypted, AEAD-authenticated RPC request onto its domain handler
/// and transmit the structured response over the appropriate CPCP priority class (`P0..P3`).
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_rpc(
    state: Arc<AppState>,
    tx: PriorityTx,
    client: Arc<VerifiedClientIdentity>,
    traffic_class: u8,
    op_id: u64,
    flip_key: u64,
    flip_status: u8,
    env: RpcEnvelope,
) {
    let req_id = env.req_id;
    let reply_class = match op_id {
        OP_HEALTH_GET => 0,
        OP_POSTS_LIST | OP_STATS_OVERVIEW | OP_POSTS_EXPORT_CSV => 2,
        OP_POSTS_EXPORT_STREAM => 2,
        _ => traffic_class.min(2),
    };

    if op_id == OP_POSTS_CREATE {
        match posts::handle_create_post(&state, &client, flip_key, flip_status, &env).await {
            Ok((status, data, dedup)) => {
                tx.send_ok(reply_class, req_id, status, data, dedup, state.snapshot())
                    .await;
            }
            Err(err) => {
                tx.send_err(reply_class, req_id, err, state.snapshot()).await;
            }
        }
        return;
    }

    let outcome = match op_id {
        OP_HEALTH_GET => stats::handle_health_rpc(&state).await,
        OP_ROUTES_MANIFEST => stats::handle_routes_manifest_rpc(&state).await,
        OP_AUTH_REGISTER => auth::handle_register(&state, &client, &env).await,
        OP_AUTH_LOGIN => auth::handle_login(&state, &client, &env).await,
        OP_AUTH_ME => auth::handle_me(&state, &env).await,
        OP_AUTH_PROFILE => auth::handle_update_profile(&state, &env).await,
        OP_AUTH_PASSWORD => auth::handle_change_password(&state, &env).await,
        OP_POSTS_LIST => posts::handle_list_posts(&state, &client, &env).await,
        OP_POSTS_GET => posts::handle_get_post(&state, &env).await,
        OP_POSTS_UPDATE => posts::handle_update_post(&state, &client, &env).await,
        OP_POSTS_DELETE => posts::handle_delete_post(&state, &client, &env).await,
        OP_POSTS_EXPORT_STREAM => posts::handle_export_stream(&state, &tx, &env).await,
        OP_POSTS_EXPORT_CSV => posts::handle_export_csv(&state, &env).await,
        OP_BOOKMARKS_LIST => bookmarks::handle_list_bookmarks(&state, &env).await,
        OP_BOOKMARKS_ADD => bookmarks::handle_add_bookmark(&state, &env).await,
        OP_BOOKMARKS_REMOVE => bookmarks::handle_remove_bookmark(&state, &env).await,
        OP_STATS_OVERVIEW => stats::handle_stats_overview(&state).await,
        OP_HCAP_REVOKE => posts::handle_hcap_revoke(&state, &client, &env).await,
        OP_AI_PROCESS_SUBMISSION => ai_triage::handle_ai_process_submission(&state, &env).await,
        OP_AI_MODERATE_DELETE => ai_triage::handle_ai_moderate_delete(&state, &client, &env).await,
        OP_ADMIN_REGISTER_ENCLAVE_PK => {
            auth::handle_register_enclave_pk(&state, &client, &env).await
        }
        unknown => Err(AppError::bad_request(format!(
            "Unknown HyperII HES operation id: {unknown}"
        ))),
    };

    match outcome {
        Ok((status, data)) => {
            tx.send_ok(reply_class, req_id, status, data, false, state.snapshot())
                .await;
        }
        Err(err) => {
            tx.send_err(reply_class, req_id, err, state.snapshot()).await;
        }
    }
}
