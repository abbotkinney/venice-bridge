mod models;
mod routes;
mod state;

use axum::Router;
use std::{env, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use crate::{routes::router, state::AppState};

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "venice_spectrum_manager=info,tower_http=info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let token = env::var("SPECTRUM_API_TOKEN").unwrap_or_default();
    if token.trim().len() < 32 {
        tracing::warn!("SPECTRUM_API_TOKEN is missing or shorter than 32 characters; protected API will reject requests");
    }

    let state = Arc::new(AppState::new(token));
    let app = router(state).layer(TraceLayer::new_for_http());

    let host = env::var("SPECTRUM_BIND").unwrap_or_else(|_| "0.0.0.0".into());
    let port = env::var("SPECTRUM_PORT").ok()
        .and_then(|v| v.parse::<u16>().ok()).unwrap_or(8080);
    let addr: SocketAddr = format!("{host}:{port}").parse()
        .expect("SPECTRUM_BIND and SPECTRUM_PORT must form a valid socket address");

    let listener = TcpListener::bind(addr).await.expect("failed to bind listener");
    tracing::info!(%addr, "Venice Spectrum Manager listening");
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal())
        .await.expect("server error");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
