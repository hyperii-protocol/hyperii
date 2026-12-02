#![forbid(unsafe_code)]
//! PostgreSQL repository for reader/admin `bookmarks` (Saved reading list).

use deadpool_postgres::Pool;

use crate::error::AppError;
use crate::models::PostRecord;

/// List all stories saved by `user_id` (hides unpublished drafts from non-admin readers).
pub async fn list_by_user(
    pool: &Pool,
    user_id: i32,
    is_admin: bool,
) -> Result<Vec<PostRecord>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let draft_guard = if is_admin {
        ""
    } else {
        "AND p.published = true"
    };

    let rows = client
        .query(
            &format!(
                "SELECT
                    p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category, p.tags,
                    p.published, p.views_count, p.metadata, p.created_at, p.updated_at,
                    u.full_name AS author_name,
                    u.email AS author_email,
                    true AS bookmarked
                 FROM bookmarks b
                 JOIN posts p ON p.id = b.post_id
                 JOIN users u ON u.id = p.author_id
                 WHERE b.user_id = $1 {draft_guard}
                 ORDER BY b.created_at DESC"
            ),
            &[&user_id],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to list bookmarks: {e}")))?;

    Ok(rows
        .iter()
        .map(|row| PostRecord {
            id: row.get("id"),
            author_id: row.get("author_id"),
            title: row.get("title"),
            slug: row.get("slug"),
            excerpt: row.get("excerpt"),
            content: row.get("content"),
            category: row.get("category"),
            tags: row.get("tags"),
            published: row.get("published"),
            views_count: row.get("views_count"),
            metadata: row.get("metadata"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
            author_name: row.try_get("author_name").ok(),
            author_email: row.try_get("author_email").ok(),
            bookmarked: Some(true),
        })
        .collect())
}

/// Idempotently add a story to the authenticated user's reading list.
pub async fn add_bookmark(
    pool: &Pool,
    user_id: i32,
    post_id: i32,
    is_admin: bool,
) -> Result<(), AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let post_row = client
        .query_opt("SELECT published FROM posts WHERE id = $1", &[&post_id])
        .await
        .map_err(|e| AppError::internal(format!("DB query error: {e}")))?;

    let Some(row) = post_row else {
        return Err(AppError::not_found("Story not found."));
    };
    let published: bool = row.get("published");
    if !published && !is_admin {
        return Err(AppError::not_found("Story not found."));
    }

    client
        .execute(
            "INSERT INTO bookmarks (user_id, post_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            &[&user_id, &post_id],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to add bookmark: {e}")))?;

    Ok(())
}

/// Remove a story from the authenticated user's reading list.
pub async fn remove_bookmark(pool: &Pool, user_id: i32, post_id: i32) -> Result<(), AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    client
        .execute(
            "DELETE FROM bookmarks WHERE user_id = $1 AND post_id = $2",
            &[&user_id, &post_id],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to remove bookmark: {e}")))?;

    Ok(())
}
