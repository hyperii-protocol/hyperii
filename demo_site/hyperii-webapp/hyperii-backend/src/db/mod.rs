#![forbid(unsafe_code)]
//! PostgreSQL connection pool initialization, schema bootstrap, and modular repositories.
//!
//! Submodules:
//! - [`user_repo`]: Accounts, bcrypt password credentials, and profile management.
//! - [`post_repo`]: Editorial story queries, dynamic `JSONB` metadata CRUD, and OOM-safe export seeds.
//! - [`bookmark_repo`]: Reader/admin reading-list bookmarks.
//! - [`stats_repo`]: Real-time newsroom analytics rollups.

pub mod bookmark_repo;
pub mod post_repo;
pub mod stats_repo;
pub mod user_repo;

use std::path::{Path, PathBuf};
use std::time::Duration;

use deadpool_postgres::{Config as PgConfig, Pool, Runtime};
use tokio_postgres::NoTls;
use tracing::{info, warn};

/// Parse a `postgres://user:pass@host:port/dbname` URI into a `deadpool_postgres::Config`.
pub fn parse_database_url(url: &str) -> PgConfig {
    let mut cfg = PgConfig::new();
    let stripped = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .unwrap_or(url);

    let (auth_part, host_db_part) = match stripped.split_once('@') {
        Some((a, b)) => (Some(a), b),
        None => (None, stripped),
    };

    if let Some(auth) = auth_part {
        if let Some((user, pass)) = auth.split_once(':') {
            cfg.user = Some(user.to_string());
            cfg.password = Some(pass.to_string());
        } else {
            cfg.user = Some(auth.to_string());
        }
    }

    let (host_port, db_and_query) = match host_db_part.split_once('/') {
        Some((hp, dq)) => (hp, dq),
        None => (host_db_part, "standarddispatch"),
    };

    let dbname = db_and_query.split('?').next().unwrap_or("standarddispatch");
    cfg.dbname = Some(if dbname.is_empty() {
        "standarddispatch".to_string()
    } else {
        dbname.to_string()
    });

    if let Some((host, port_str)) = host_port.rsplit_once(':') {
        cfg.host = Some(host.to_string());
        if let Ok(port) = port_str.parse::<u16>() {
            cfg.port = Some(port);
        }
    } else if !host_port.is_empty() {
        cfg.host = Some(host_port.to_string());
    }

    cfg
}

/// Create a bounded PostgreSQL connection pool tuned for 1.0 vCPU / 512 MiB container caps.
pub fn create_pool(database_url: &str) -> Result<Pool, String> {
    let mut cfg = parse_database_url(database_url);
    cfg.pool = Some(deadpool_postgres::PoolConfig::new(16));
    cfg.create_pool(Some(Runtime::Tokio1), NoTls)
        .map_err(|e| format!("Failed to create PostgreSQL pool: {e}"))
}

/// Wait for PostgreSQL readiness and idempotently apply `db/init.sql` if tables are absent.
pub async fn wait_and_init_schema(
    pool: &Pool,
    explicit_init_sql: Option<&Path>,
) -> Result<(), String> {
    let mut attempts = 0u32;
    let client = loop {
        attempts += 1;
        match pool.get().await {
            Ok(c) => break c,
            Err(e) if attempts < 30 => {
                warn!("Waiting for PostgreSQL ({attempts}/30): {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                return Err(format!(
                    "PostgreSQL unreachable after {attempts} attempts: {e}"
                ))
            }
        }
    };

    // Check whether the schema has already been initialized by the Postgres entrypoint.
    let initialized: bool = client
        .query_opt("SELECT to_regclass('public.posts') IS NOT NULL", &[])
        .await
        .ok()
        .flatten()
        .and_then(|row| row.try_get::<_, Option<bool>>(0).ok().flatten())
        .unwrap_or(false);

    if initialized {
        info!("PostgreSQL schema already initialized (users/posts/bookmarks present).");
        return Ok(());
    }

    let candidate_paths: Vec<PathBuf> = [
        explicit_init_sql.map(Path::to_path_buf),
        Some(PathBuf::from("/app/db/init.sql")),
        Some(PathBuf::from("../db/init.sql")),
        Some(PathBuf::from("db/init.sql")),
    ]
    .into_iter()
    .flatten()
    .collect();

    for path in candidate_paths {
        if let Ok(sql) = std::fs::read_to_string(&path) {
            info!("Applying idempotent database schema from {}", path.display());
            client
                .batch_execute(&sql)
                .await
                .map_err(|e| format!("Failed to execute {}: {e}", path.display()))?;
            return Ok(());
        }
    }

    warn!("No init.sql found on disk; assuming external PostgreSQL container initialized schema.");
    Ok(())
}

/// Lightweight health probe verifying active PostgreSQL connectivity and total/published story counts.
pub async fn query_health(pool: &Pool) -> Result<(i64, i64), String> {
    let client = pool
        .get()
        .await
        .map_err(|e| format!("Database connection error: {e}"))?;
    let row = client
        .query_one(
            "SELECT
                COUNT(*)::BIGINT AS total,
                COUNT(*) FILTER (WHERE published = true)::BIGINT AS published_total
             FROM posts",
            &[],
        )
        .await
        .map_err(|e| format!("Database query error: {e}"))?;
    Ok((
        row.get::<_, i64>("total"),
        row.get::<_, i64>("published_total"),
    ))
}
