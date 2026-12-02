#![forbid(unsafe_code)]
//! PostgreSQL repository for `users` accounts, authentication credentials, and profiles.

use deadpool_postgres::Pool;
use tokio_postgres::Row;

use crate::error::AppError;
use crate::models::AuthUser;

/// Internal user record including bcrypt `password_hash` for credential verification.
pub struct UserWithHash {
    pub user: AuthUser,
    pub password_hash: String,
}

fn map_user(row: &Row) -> AuthUser {
    AuthUser {
        id: row.get("id"),
        email: row.get("email"),
        full_name: row.get("full_name"),
        bio: row.get("bio"),
        role: row.get("role"),
    }
}

/// Look up an account by case-insensitive normalized email address.
pub async fn find_by_email(pool: &Pool, email: &str) -> Result<Option<UserWithHash>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let row = client
        .query_opt(
            "SELECT id, email, password_hash, full_name, bio, role
             FROM users
             WHERE LOWER(email) = LOWER($1)
             LIMIT 1",
            &[&email],
        )
        .await
        .map_err(|e| AppError::internal(format!("DB query error: {e}")))?;

    Ok(row.map(|r| UserWithHash {
        user: map_user(&r),
        password_hash: r.get("password_hash"),
    }))
}

/// Look up a public user profile by numeric primary key.
pub async fn find_by_id(pool: &Pool, user_id: i32) -> Result<Option<AuthUser>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let row = client
        .query_opt(
            "SELECT id, email, full_name, bio, role
             FROM users
             WHERE id = $1
             LIMIT 1",
            &[&user_id],
        )
        .await
        .map_err(|e| AppError::internal(format!("DB query error: {e}")))?;

    Ok(row.map(|r| map_user(&r)))
}

/// Look up a user account including bcrypt hash by primary key (used for password changes).
pub async fn find_with_hash_by_id(
    pool: &Pool,
    user_id: i32,
) -> Result<Option<UserWithHash>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let row = client
        .query_opt(
            "SELECT id, email, password_hash, full_name, bio, role
             FROM users
             WHERE id = $1
             LIMIT 1",
            &[&user_id],
        )
        .await
        .map_err(|e| AppError::internal(format!("DB query error: {e}")))?;

    Ok(row.map(|r| UserWithHash {
        user: map_user(&r),
        password_hash: r.get("password_hash"),
    }))
}

/// Register a new `reader` account (self-registration is always restricted to `reader` role).
pub async fn create_reader(
    pool: &Pool,
    email: &str,
    password_hash: &str,
    full_name: &str,
) -> Result<AuthUser, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let row = client
        .query_one(
            "INSERT INTO users (email, password_hash, full_name, bio, role)
             VALUES ($1, $2, $3, '', 'reader')
             RETURNING id, email, full_name, bio, role",
            &[&email, &password_hash, &full_name],
        )
        .await
        .map_err(|e| {
            if let Some(db_err) = e.as_db_error() {
                if db_err.code().code() == "23505" {
                    return AppError::conflict("An account with this email already exists.");
                }
            }
            AppError::internal(format!("Failed to create user: {e}"))
        })?;

    Ok(map_user(&row))
}

/// Update `full_name` and `bio` for the authenticated user.
pub async fn update_profile(
    pool: &Pool,
    user_id: i32,
    full_name: &str,
    bio: &str,
) -> Result<AuthUser, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let row = client
        .query_opt(
            "UPDATE users
             SET full_name = $2, bio = $3, updated_at = NOW()
             WHERE id = $1
             RETURNING id, email, full_name, bio, role",
            &[&user_id, &full_name, &bio],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to update profile: {e}")))?;

    row.map(|r| map_user(&r))
        .ok_or_else(|| AppError::not_found("User account not found."))
}

/// Persist a new bcrypt password hash for the authenticated user.
pub async fn update_password(
    pool: &Pool,
    user_id: i32,
    new_password_hash: &str,
) -> Result<(), AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let affected = client
        .execute(
            "UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1",
            &[&user_id, &new_password_hash],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to update password: {e}")))?;

    if affected == 0 {
        return Err(AppError::not_found("User account not found."));
    }
    Ok(())
}
