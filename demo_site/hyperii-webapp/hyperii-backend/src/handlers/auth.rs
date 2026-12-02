#![forbid(unsafe_code)]
//! Authentication, profile management, `HCapTokenV3` session minting, and Human Enclave PK registration.

use serde_json::{json, Value};

use crate::db::user_repo;
use crate::error::AppError;
use crate::models::{AuthUser, RpcEnvelope, VerifiedClientIdentity};
use crate::security::hcap::{mint_session_hcap, verify_hcap_chain};
use crate::security::{decode_hex_fixed, sign_session_jwt, to_hex, verify_session_jwt};
use crate::state::AppState;
use crate::transport::opcodes::OP_ADMIN_REGISTER_ENCLAVE_PK;

/// Helper verifying the caller's session JWT and returning the authenticated `AuthUser`.
pub fn require_user(state: &AppState, env: &RpcEnvelope) -> Result<AuthUser, AppError> {
    verify_session_jwt(env.token.as_deref(), &state.jwt_secret)
        .ok_or_else(|| AppError::unauthenticated("Authentication required. Please sign in."))
}

/// Helper verifying the caller is an authenticated `admin`.
pub fn require_admin(state: &AppState, env: &RpcEnvelope) -> Result<AuthUser, AppError> {
    let user = require_user(state, env)?;
    if user.role != "admin" {
        return Err(AppError::permission_denied(
            "Administrator privileges are required for this action.",
        ));
    }
    Ok(user)
}

/// `OP_AUTH_REGISTER (3)`: Create a new `reader` account and mint its session-bound `HCapTokenV3`.
pub async fn handle_register(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let email = env
        .body
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let password = env
        .body
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("");
    let full_name = env
        .body
        .get("fullName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    if !email.contains('@') || email.len() < 5 {
        return Err(AppError::bad_request(
            "Please provide a valid email address.",
        ));
    }
    if password.len() < 6 {
        return Err(AppError::bad_request(
            "Password must be at least 6 characters long.",
        ));
    }
    if full_name.len() < 2 {
        return Err(AppError::bad_request(
            "Full name must be at least 2 characters long.",
        ));
    }

    let hash = bcrypt::hash(password, 10)
        .map_err(|e| AppError::internal(format!("Password hashing error: {e}")))?;
    let user = user_repo::create_reader(&state.pool, &email, &hash, full_name).await?;
    let token = sign_session_jwt(&user, &state.jwt_secret).map_err(AppError::internal)?;
    let hcap = mint_session_hcap(state, &user, client);

    Ok((
        201,
        json!({
            "ok": true,
            "token": token,
            "user": user,
            "hcap": hcap
        }),
    ))
}

/// `OP_AUTH_LOGIN (4)`: Verify bcrypt credentials and mint a session-bound `HCapTokenV3`.
pub async fn handle_login(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let email = env
        .body
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let password = env
        .body
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("");

    if email.is_empty() || password.is_empty() {
        return Err(AppError::bad_request("Email and password are required."));
    }

    let record = user_repo::find_by_email(&state.pool, &email)
        .await?
        .ok_or_else(|| AppError::unauthenticated("Invalid email or password."))?;

    let valid = bcrypt::verify(password, &record.password_hash).unwrap_or(false);
    if !valid {
        return Err(AppError::unauthenticated("Invalid email or password."));
    }

    let token = sign_session_jwt(&record.user, &state.jwt_secret).map_err(AppError::internal)?;
    let hcap = mint_session_hcap(state, &record.user, client);

    Ok((
        200,
        json!({
            "ok": true,
            "token": token,
            "user": record.user,
            "hcap": hcap
        }),
    ))
}

/// `OP_AUTH_ME (5)`: Return the fresh database profile for the current JWT (never mints new HCap).
pub async fn handle_me(state: &AppState, env: &RpcEnvelope) -> Result<(u16, Value), AppError> {
    let claims = require_user(state, env)?;
    let user = user_repo::find_by_id(&state.pool, claims.id)
        .await?
        .ok_or_else(|| AppError::unauthenticated("Account no longer exists."))?;

    Ok((200, json!({ "ok": true, "user": user })))
}

/// `OP_AUTH_PROFILE (6)`: Update the authenticated user's `fullName` and `bio`.
pub async fn handle_update_profile(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let claims = require_user(state, env)?;
    let full_name = env
        .body
        .get("fullName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let bio = env
        .body
        .get("bio")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    if full_name.len() < 2 {
        return Err(AppError::bad_request(
            "Display name must be at least 2 characters long.",
        ));
    }

    let user = user_repo::update_profile(&state.pool, claims.id, full_name, bio).await?;
    let token = sign_session_jwt(&user, &state.jwt_secret).map_err(AppError::internal)?;

    Ok((
        200,
        json!({
            "ok": true,
            "token": token,
            "user": user
        }),
    ))
}

/// `OP_AUTH_PASSWORD (7)`: Verify current password and persist a new bcrypt hash.
pub async fn handle_change_password(
    state: &AppState,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let claims = require_user(state, env)?;
    let current_password = env
        .body
        .get("currentPassword")
        .and_then(Value::as_str)
        .unwrap_or("");
    let new_password = env
        .body
        .get("newPassword")
        .and_then(Value::as_str)
        .unwrap_or("");

    if new_password.len() < 6 {
        return Err(AppError::bad_request(
            "New password must be at least 6 characters long.",
        ));
    }

    let record = user_repo::find_with_hash_by_id(&state.pool, claims.id)
        .await?
        .ok_or_else(|| AppError::not_found("User account not found."))?;

    if !bcrypt::verify(current_password, &record.password_hash).unwrap_or(false) {
        return Err(AppError::bad_request("Current password is incorrect."));
    }

    let new_hash = bcrypt::hash(new_password, 10)
        .map_err(|e| AppError::internal(format!("Password hashing error: {e}")))?;
    user_repo::update_password(&state.pool, claims.id, &new_hash).await?;

    Ok((200, json!({ "ok": true })))
}

/// `OP_ADMIN_REGISTER_ENCLAVE_PK (22)`: Register the Admin's browser-isolated Human Enclave public key.
///
/// The matching private key (`human_approver_sk`) NEVER leaves browser WASM memory.
pub async fn handle_register_enclave_pk(
    state: &AppState,
    client: &VerifiedClientIdentity,
    env: &RpcEnvelope,
) -> Result<(u16, Value), AppError> {
    let _admin = require_admin(state, env)?;
    verify_hcap_chain(
        state,
        env.hcap_chain.as_ref(),
        &client.session_hgei,
        OP_ADMIN_REGISTER_ENCLAVE_PK as u32,
        1,
    )
    .await?;

    let pk_hex = env
        .body
        .get("approverPkHex")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::bad_request("Missing approverPkHex (32-byte Ed25519 public key)."))?;

    let pk = decode_hex_fixed::<32>(pk_hex, "approverPkHex").map_err(AppError::bad_request)?;
    *state.human_approver_pk.write().await = pk;

    Ok((
        200,
        json!({
            "ok": true,
            "humanApproverPkHex": to_hex(&pk)
        }),
    ))
}
