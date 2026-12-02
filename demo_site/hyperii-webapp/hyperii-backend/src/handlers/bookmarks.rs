#![forbid(unsafe_code)]
//! Reader & admin reading-list bookmark handlers (`OP_BOOKMARKS_LIST/ADD/REMOVE`).

use serde_json::{json, Value};

use crate::db::bookmark_repo;
use crate::error::AppError;
use crate::handlers::auth::require_user;
use crate::models::RpcEnvelope;
use crate::state::AppState;

/// `OP_BOOKMARKS_LIST (15)`: List all stories saved by the authenticated user.
pub async fn handle_list_bookmarks(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let user = require_user(state, env)?;
    let posts = bookmark_repo::list_by_user(&state.pool, user.id, user.role == "admin").await?;
    Ok((200, json!({ "ok": true, "posts": posts })))
}

/// `OP_BOOKMARKS_ADD (16)`: Save a story to the authenticated user's reading list.
pub async fn handle_add_bookmark(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let user = require_user(state, env)?;
    let post_id = env
        .body
        .get("postId")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .filter(|&id| id > 0)
        .ok_or_else(|| AppError::bad_request("Valid numeric postId is required."))?;

    bookmark_repo::add_bookmark(&state.pool, user.id, post_id, user.role == "admin").await?;
    Ok((200, json!({ "ok": true, "postId": post_id })))
}

/// `OP_BOOKMARKS_REMOVE (17)`: Remove a story from the authenticated user's reading list.
pub async fn handle_remove_bookmark(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let user = require_user(state, env)?;
    let post_id = env
        .body
        .get("postId")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .filter(|&id| id > 0)
        .ok_or_else(|| AppError::bad_request("Valid numeric postId is required."))?;

    bookmark_repo::remove_bookmark(&state.pool, user.id, post_id).await?;
    Ok((200, json!({ "ok": true, "postId": post_id })))
}
