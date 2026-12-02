#![forbid(unsafe_code)]
//! StandardDispatch HyperII v3.0 Backend Entrypoint.
//!
//! Boot sequence:
//! 1. Install `rustls::crypto::ring` provider & initialize structured `tracing` logs.
//! 2. Parse and statically lint `contracts/standarddispatch.hcs` via `hyperii-hcs`.
//! 3. Connect to PostgreSQL 18 and idempotently ensure schema/seed readiness.
//! 4. Bind the HTTPS/WSS (or HTTP/WS if `TLS_ENABLED=false`) listener on `0.0.0.0:4000`
//!    with graceful shutdown on `Ctrl-C` / `SIGTERM`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use tracing::{error, info};

use standarddispatch_hyperii_server::build_router;
use standarddispatch_hyperii_server::config::ServerConfig;
use standarddispatch_hyperii_server::db::{create_pool, wait_and_init_schema};
use standarddispatch_hyperii_server::state::AppState;
use standarddispatch_hyperii_server::transport::opcodes::load_and_verify_contract;

async fn shutdown_signal(handle: Handle) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    info!("Shutdown signal received; draining active HyperII sessions gracefully...");
    handle.graceful_shutdown(Some(std::time::Duration::from_secs(5)));
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "standarddispatch_hyperii_server=info,hyperii_backend=info".into()),
        )
        .init();

    let cfg = ServerConfig::from_env();

    // 1. Verify normative `.hcs` contract at startup using the real `hyperii-hcs` compiler
    let contract_ast = match load_and_verify_contract() {
        Ok(ast) => ast,
        Err(err) => {
            error!("Fatal: HyperII .hcs contract verification failed: {err}");
            std::process::exit(1);
        }
    };

    // 2. Connect to PostgreSQL 18 and ensure schema/seed tables exist
    let pool = match create_pool(&cfg.database_url) {
        Ok(p) => p,
        Err(err) => {
            error!("Fatal: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = wait_and_init_schema(&pool, cfg.init_sql_path.as_deref()).await {
        error!("Fatal: {err}");
        std::process::exit(1);
    }

    let state = Arc::new(AppState::new(pool, cfg.jwt_secret.clone(), contract_ast));
    let app = build_router(Arc::clone(&state));

    let addr: SocketAddr = format!("{}:{}", cfg.bind_host, cfg.port)
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], cfg.port)));

    let handle = Handle::new();
    let shutdown_handle = handle.clone();
    tokio::spawn(async move {
        shutdown_signal(shutdown_handle).await;
    });

    info!(
        "StandardDispatch HyperII v3.0 server booted | HGEI={} | schema_id={} | bind={} | tls={}",
        state.server_hgei, state.contract_schema_id_hex, addr, cfg.tls_enabled
    );

    if cfg.tls_enabled {
        let tls_cfg = match RustlsConfig::from_pem_file(&cfg.tls_cert_path, &cfg.tls_key_path).await
        {
            Ok(c) => c,
            Err(err) => {
                error!(
                    "Fatal: Failed to load TLS cert ({}) / key ({}): {err}",
                    cfg.tls_cert_path.display(),
                    cfg.tls_key_path.display()
                );
                std::process::exit(1);
            }
        };

        if let Err(err) = axum_server::bind_rustls(addr, tls_cfg)
            .handle(handle)
            .serve(app.into_make_service())
            .await
        {
            error!("HTTPS server exited with error: {err}");
            std::process::exit(1);
        }
    } else if let Err(err) = axum_server::bind(addr)
        .handle(handle)
        .serve(app.into_make_service())
        .await
    {
        error!("HTTP server exited with error: {err}");
        std::process::exit(1);
    }
}
