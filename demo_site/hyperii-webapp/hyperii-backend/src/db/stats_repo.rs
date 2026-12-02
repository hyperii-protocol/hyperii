#![forbid(unsafe_code)]
//! PostgreSQL repository for live newsroom analytics (`OP_STATS_OVERVIEW`).

use deadpool_postgres::Pool;

use crate::error::AppError;
use crate::models::{AnalyticsOverview, CategoryStat, TopPostStat};

/// Compute complete editorial analytics metrics matching the frontend `AnalyticsOverview` DTO.
pub async fn get_analytics_overview(
    pool: &Pool,
    active_readers_online: u64,
) -> Result<AnalyticsOverview, AppError> {
    let client = pool
        .get()
        .await
        .map_err(|e| AppError::internal(format!("DB pool error: {e}")))?;

    let totals = client
        .query_one(
            "SELECT
                COUNT(*)::BIGINT AS total_posts,
                COUNT(*) FILTER (WHERE published = true)::BIGINT AS published_posts,
                COUNT(*) FILTER (WHERE published = false)::BIGINT AS draft_posts,
                COALESCE(SUM(views_count), 0)::BIGINT AS total_views
             FROM posts",
            &[],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to query post totals: {e}")))?;

    let total_bookmarks: i64 = client
        .query_one("SELECT COUNT(*)::BIGINT AS total FROM bookmarks", &[])
        .await
        .map_err(|e| AppError::internal(format!("Failed to query bookmark count: {e}")))?
        .get("total");

    let total_users: i64 = client
        .query_one("SELECT COUNT(*)::BIGINT AS total FROM users", &[])
        .await
        .map_err(|e| AppError::internal(format!("Failed to query user count: {e}")))?
        .get("total");

    let cat_rows = client
        .query(
            "SELECT
                category,
                COUNT(*)::BIGINT AS count,
                COALESCE(SUM(views_count), 0)::BIGINT AS views
             FROM posts
             WHERE published = true
             GROUP BY category
             ORDER BY views DESC, count DESC",
            &[],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to query category stats: {e}")))?;

    let categories: Vec<CategoryStat> = cat_rows
        .iter()
        .map(|r| CategoryStat {
            category: r.get("category"),
            count: r.get("count"),
            views: r.get("views"),
        })
        .collect();

    let top_rows = client
        .query(
            "SELECT id, title, slug, category, views_count
             FROM posts
             WHERE published = true
             ORDER BY views_count DESC, created_at DESC
             LIMIT 5",
            &[],
        )
        .await
        .map_err(|e| AppError::internal(format!("Failed to query top posts: {e}")))?;

    let top_posts: Vec<TopPostStat> = top_rows
        .iter()
        .map(|r| TopPostStat {
            id: r.get("id"),
            title: r.get("title"),
            slug: r.get("slug"),
            category: r.get("category"),
            views_count: r.get("views_count"),
        })
        .collect();

    Ok(AnalyticsOverview {
        total_posts: totals.get("total_posts"),
        published_posts: totals.get("published_posts"),
        draft_posts: totals.get("draft_posts"),
        total_views: totals.get("total_views"),
        total_bookmarks,
        total_users,
        active_readers_online,
        categories,
        top_posts,
    })
}
