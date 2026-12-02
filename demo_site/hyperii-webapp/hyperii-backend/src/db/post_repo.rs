#![forbid(unsafe_code)]
//! PostgreSQL repository for `posts` (stories, full-text search, dynamic `JSONB` metadata, and exports).

use deadpool_postgres::Pool;
use serde_json::{json, Value};
use tokio_postgres::{types::ToSql, Row};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::PostRecord;

/// Query parameters for paginated story listing (`OP_POSTS_LIST`).
pub struct PostListFilter {
    pub q: String,
    pub category: String,
    pub tag: String,
    pub sort: String,
    pub page: i64,
    pub limit: i64,
    pub include_drafts: bool,
    pub viewer_user_id: Option<i32>,
}

/// Paginated story listing payload including faceted categories & tags.
pub struct PostListPage {
    pub posts: Vec<PostRecord>,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    pub total: i64,
}

/// Input payload for creating or updating an editorial story.
pub struct PostWriteInput {
    pub title: String,
    pub category: String,
    pub tags: Vec<String>,
    pub excerpt: String,
    pub content: String,
    pub published: bool,
    pub metadata: Value,
}

fn map_post(row: &Row) -> PostRecord {
    PostRecord {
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
        bookmarked: row.try_get("bookmarked").ok(),
    }
}

/// Generate a URL-safe editorial slug with a unique short random suffix.
pub fn slugify(title: &str) -> String {
    let mut slug = String::with_capacity(title.len().min(60));
    let mut prev_dash = false;
    for ch in title.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            slug.push(lower);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 56 {
            break;
        }
    }
    let clean = slug.trim_matches('-');
    let base = if clean.is_empty() { "story" } else { clean };
    let suffix = &Uuid::new_v4().simple().to_string()[0..6];
    format!("{base}-{suffix}")
}

/// Query stories with full search, category/tag filters, sorting, pagination, and viewer bookmark state.
pub async fn list_posts(pool: &Pool, filter: &PostListFilter) -> Result<PostListPage, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let mut conditions: Vec<String> = Vec::new();
    let mut owned_strings: Vec<String> = Vec::new();

    if !filter.include_drafts {
        conditions.push("p.published = true".to_string());
    }

    let q_trim = filter.q.trim();
    if !q_trim.is_empty() {
        owned_strings.push(format!("%{q_trim}%"));
        let idx = owned_strings.len();
        conditions.push(format!(
            "(p.title ILIKE ${idx} OR p.excerpt ILIKE ${idx} OR p.content ILIKE ${idx} OR p.category ILIKE ${idx})"
        ));
    }

    let cat_trim = filter.category.trim();
    if !cat_trim.is_empty() && !cat_trim.eq_ignore_ascii_case("ALL") {
        owned_strings.push(cat_trim.to_string());
        let idx = owned_strings.len();
        conditions.push(format!("p.category = ${idx}"));
    }

    let tag_trim = filter.tag.trim();
    if !tag_trim.is_empty() {
        owned_strings.push(tag_trim.to_string());
        let idx = owned_strings.len();
        conditions.push(format!("${idx} = ANY(p.tags)"));
    }

    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };

    let order_clause = match filter.sort.as_str() {
        "oldest" => "p.created_at ASC, p.id ASC",
        "views" => "p.views_count DESC, p.created_at DESC, p.id DESC",
        "title" => "LOWER(p.title) ASC, p.id ASC",
        _ => "p.created_at DESC, p.id DESC",
    };

    let filter_params: Vec<&(dyn ToSql + Sync)> = owned_strings
        .iter()
        .map(|s| s as &(dyn ToSql + Sync))
        .collect();

    let count_sql = format!("SELECT COUNT(*)::BIGINT AS total FROM posts p {where_clause}");
    let total: i64 = client
        .query_one(&count_sql, &filter_params)
        .await
        .map_err(|e| AppError::internal(format!("Failed to count posts: {e}")))?
        .get("total");

    let limit = filter.limit.clamp(1, 50);
    let page = filter.page.max(1);
    let offset = (page - 1) * limit;

    let user_id_val = filter.viewer_user_id.unwrap_or(-1);
    let user_param_idx = owned_strings.len() + 1;
    let limit_param_idx = owned_strings.len() + 2;
    let offset_param_idx = owned_strings.len() + 3;

    let mut page_params: Vec<&(dyn ToSql + Sync)> = filter_params;
    page_params.push(&user_id_val);
    page_params.push(&limit);
    page_params.push(&offset);

    let list_sql = format!(
        "SELECT
            p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category, p.tags,
            p.published, p.views_count, p.metadata, p.created_at, p.updated_at,
            u.full_name AS author_name,
            u.email AS author_email,
            (b.post_id IS NOT NULL) AS bookmarked
         FROM posts p
         JOIN users u ON u.id = p.author_id
         LEFT JOIN bookmarks b ON b.post_id = p.id AND b.user_id = ${user_param_idx}
         {where_clause}
         ORDER BY {order_clause}
         LIMIT ${limit_param_idx} OFFSET ${offset_param_idx}"
    );

    let rows = client
        .query(&list_sql, &page_params)
        .await
        .map_err(|e| AppError::internal(format!("Failed to list posts: {e}")))?;
    let posts: Vec<PostRecord> = rows.iter().map(map_post).collect();

    let facet_where = if filter.include_drafts {
        ""
    } else {
        "WHERE published = true"
    };

    let cat_rows = client
        .query(
            &format!("SELECT DISTINCT category FROM posts {facet_where} ORDER BY category ASC"),
            &[],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to query categories: {e}")))?;
    let categories: Vec<String> = cat_rows.iter().map(|r| r.get("category")).collect();

    let tag_rows = client
        .query(
            &format!(
                "SELECT DISTINCT UNNEST(tags) AS tag FROM posts {facet_where} ORDER BY tag ASC LIMIT 30"
            ),
            &[],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to query tags: {e}")))?;
    let tags: Vec<String> = tag_rows.iter().map(|r| r.get("tag")).collect();

    Ok(PostListPage {
        posts,
        categories,
        tags,
        total,
    })
}

/// Fetch a single story by numeric ID or slug, optionally incrementing `views_count` for published stories.
pub async fn find_by_slug_or_id(
    pool: &Pool,
    slug_or_id: &str,
    viewer_user_id: Option<i32>,
    include_drafts: bool,
    increment_views: bool,
) -> Result<Option<PostRecord>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let viewer_id = viewer_user_id.unwrap_or(-1);
    let maybe_id = slug_or_id.trim().parse::<i32>().ok();

    let row = if let Some(id) = maybe_id {
        client
            .query_opt(
                "SELECT
                    p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category, p.tags,
                    p.published, p.views_count, p.metadata, p.created_at, p.updated_at,
                    u.full_name AS author_name,
                    u.email AS author_email,
                    (b.post_id IS NOT NULL) AS bookmarked
                 FROM posts p
                 JOIN users u ON u.id = p.author_id
                 LEFT JOIN bookmarks b ON b.post_id = p.id AND b.user_id = $2
                 WHERE p.id = $1
                 LIMIT 1",
                &[&id, &viewer_id],
            )
            .await
    } else {
        client
            .query_opt(
                "SELECT
                    p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category, p.tags,
                    p.published, p.views_count, p.metadata, p.created_at, p.updated_at,
                    u.full_name AS author_name,
                    u.email AS author_email,
                    (b.post_id IS NOT NULL) AS bookmarked
                 FROM posts p
                 JOIN users u ON u.id = p.author_id
                 LEFT JOIN bookmarks b ON b.post_id = p.id AND b.user_id = $2
                 WHERE p.slug = $1
                 LIMIT 1",
                &[&slug_or_id, &viewer_id],
            )
            .await
    }
    .map_err(|e| AppError::internal(format!("Failed to load story: {e}")))?;

    let Some(row) = row else {
        return Ok(None);
    };

    let mut post = map_post(&row);
    if !post.published && !include_drafts {
        return Ok(None);
    }

    if increment_views && post.published {
        if let Ok(updated) = client
            .query_one(
                "UPDATE posts SET views_count = views_count + 1 WHERE id = $1 RETURNING views_count",
                &[&post.id],
            )
            .await
        {
            post.views_count = updated.get("views_count");
        }
    }

    Ok(Some(post))
}

/// Insert a new editorial story with dynamic `JSONB` metadata and return the hydrated record.
pub async fn create_post(
    pool: &Pool,
    author_id: i32,
    input: &PostWriteInput,
) -> Result<PostRecord, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let slug = slugify(&input.title);
    let metadata = if input.metadata.is_object() {
        input.metadata.clone()
    } else {
        json!({})
    };

    let row = client
        .query_one(
            "INSERT INTO posts (author_id, title, slug, excerpt, content, category, tags, published, metadata)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id",
            &[
                &author_id,
                &input.title,
                &slug,
                &input.excerpt,
                &input.content,
                &input.category,
                &input.tags,
                &input.published,
                &metadata,
            ],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to create story: {e}")))?;

    let new_id: i32 = row.get("id");
    find_by_slug_or_id(pool, &new_id.to_string(), Some(author_id), true, false)
        .await?
        .ok_or_else(|| AppError::internal("Created story could not be re-loaded."))
}

/// Update an existing story (including dynamic `JSONB` metadata) and return the hydrated record.
pub async fn update_post(
    pool: &Pool,
    post_id: i32,
    viewer_user_id: i32,
    input: &PostWriteInput,
) -> Result<PostRecord, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let metadata = if input.metadata.is_object() {
        input.metadata.clone()
    } else {
        json!({})
    };

    let affected = client
        .execute(
            "UPDATE posts
             SET title = $2, excerpt = $3, content = $4, category = $5,
                 tags = $6, published = $7, metadata = $8, updated_at = NOW()
             WHERE id = $1",
            &[
                &post_id,
                &input.title,
                &input.excerpt,
                &input.content,
                &input.category,
                &input.tags,
                &input.published,
                &metadata,
            ],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to update story: {e}")))?;

    if affected == 0 {
        return Err(AppError::not_found("Story not found."));
    }

    find_by_slug_or_id(pool, &post_id.to_string(), Some(viewer_user_id), true, false)
        .await?
        .ok_or_else(|| AppError::not_found("Story not found after update."))
}

/// Permanently delete a story by ID, returning the deleted story's title for audit logging.
pub async fn delete_post(pool: &Pool, post_id: i32) -> Result<String, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let row = client
        .query_opt("DELETE FROM posts WHERE id = $1 RETURNING title", &[&post_id])
        .await
        .map_err(|e| AppError::internal(format!("Failed to delete story: {e}")))?;

    row.map(|r| r.get("title"))
        .ok_or_else(|| AppError::not_found("Story not found."))
}

/// Fetch stories ordered newest-first for CSV export (`OP_POSTS_EXPORT_CSV`).
pub async fn list_all_for_csv(
    pool: &Pool,
    include_drafts: bool,
) -> Result<Vec<PostRecord>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let where_clause = if include_drafts {
        ""
    } else {
        "WHERE p.published = true"
    };

    let rows = client
        .query(
            &format!(
                "SELECT
                    p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category, p.tags,
                    p.published, p.views_count, p.metadata, p.created_at, p.updated_at,
                    u.full_name AS author_name,
                    u.email AS author_email
                 FROM posts p
                 JOIN users u ON u.id = p.author_id
                 {where_clause}
                 ORDER BY p.created_at DESC, p.id DESC"
            ),
            &[],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to export stories: {e}")))?;

    Ok(rows.iter().map(map_post).collect())
}

/// Load a compact batch of real PostgreSQL records to stream OOM-safe ~64 KiB encrypted P3 chunks.
pub async fn list_seed_posts_for_stream(
    pool: &Pool,
    include_drafts: bool,
    limit: i64,
) -> Result<Vec<PostRecord>, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let where_clause = if include_drafts {
        ""
    } else {
        "WHERE p.published = true"
    };

    let rows = client
        .query(
            &format!(
                "SELECT
                    p.id, p.author_id, p.title, p.slug, p.excerpt, p.content, p.category, p.tags,
                    p.published, p.views_count, p.metadata, p.created_at, p.updated_at,
                    u.full_name AS author_name,
                    u.email AS author_email
                 FROM posts p
                 JOIN users u ON u.id = p.author_id
                 {where_clause}
                 ORDER BY p.created_at DESC, p.id DESC
                 LIMIT $1"
            ),
            &[&limit],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to query export stream batch: {e}")))?;

    Ok(rows.iter().map(map_post).collect())
}
