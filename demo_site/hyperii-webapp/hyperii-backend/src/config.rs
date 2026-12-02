#![forbid(unsafe_code)]
//! Typed runtime configuration for the StandardDispatch HyperII v3.0 backend.
//!
//! Centralizes environment variable parsing for bind addresses, TLS certificates,
//! PostgreSQL connection strings, and cryptographic key derivation seeds.

use std::path::PathBuf;

/// Validated runtime configuration loaded once at startup.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Network interface to bind (defaults to `0.0.0.0` for LAN & Docker reachability).
    pub bind_host: String,
    /// Listener port for HTTPS/WSS HyperII tunnel & diagnostic endpoints (default: `4000`).
    pub port: u16,
    /// Whether TLS (`rustls`) is enabled on the carrier listener.
    pub tls_enabled: bool,
    /// Path to PEM-encoded X.509 certificate with LAN SANs (`192.168.19.1`, `localhost`, etc.).
    pub tls_cert_path: PathBuf,
    /// Path to PEM-encoded private key matching `tls_cert_path`.
    pub tls_key_path: PathBuf,
    /// PostgreSQL 18 connection URI (`postgres://user:pass@host:port/db`).
    pub database_url: String,
    /// Master HMAC/KDF secret for session tokens and capability issuer key derivation.
    pub jwt_secret: String,
    /// Optional explicit path to `db/init.sql` for idempotent schema/seed initialization.
    pub init_sql_path: Option<PathBuf>,
}

impl ServerConfig {
    /// Load configuration from process environment variables with safe local/Docker defaults.
    pub fn from_env() -> Self {
        let bind_host = std::env::var("BIND_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
        let port = std::env::var("HYPERII_PORT")
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(4000);
        let tls_enabled = std::env::var("TLS_ENABLED")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(true);
        let tls_cert_path = PathBuf::from(
            std::env::var("TLS_CERT_PATH").unwrap_or_else(|_| "/app/certs/server.crt".to_string()),
        );
        let tls_key_path = PathBuf::from(
            std::env::var("TLS_KEY_PATH").unwrap_or_else(|_| "/app/certs/server.key".to_string()),
        );
        let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgres://postgres:postgres@127.0.0.1:5434/standarddispatch".to_string()
        });
        let jwt_secret = std::env::var("JWT_SECRET")
            .unwrap_or_else(|_| "standarddispatch-hyperii-v3-secret-2026".to_string());
        let init_sql_path = std::env::var("INIT_SQL_PATH").ok().map(PathBuf::from);

        Self {
            bind_host,
            port,
            tls_enabled,
            tls_cert_path,
            tls_key_path,
            database_url,
            jwt_secret,
            init_sql_path,
        }
    }
}
