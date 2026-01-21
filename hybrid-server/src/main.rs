use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};
use tower_http::services::ServeDir;
use tower_http::cors::CorsLayer;

mod state;
mod handlers;

use state::SharedState;
use handlers::{
    get_stats, keygen, encrypt_upload, decrypt_download,
    upload_hybrid, download_hybrid
};

// No longer embedding HTML - served from /assets

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let state = SharedState::default();
    let cors = CorsLayer::permissive();

    let app = Router::new()
        // Serve API endpoints
        .route("/api/stats", get(get_stats))
        .route("/api/keygen", post(keygen))
        .route("/api/encrypt-upload", post(encrypt_upload))
        .route("/api/decrypt-download", post(decrypt_download))
        .route("/upload", post(upload_hybrid))
        .route("/download/:id", get(download_hybrid))
        .route("/health", get(|| async { "OK" }))
        // Serve WASM pkg
        .nest_service("/pkg", ServeDir::new("pkg"))
        // Serve static assets (index.html, css, js) - Fallback for root
        .nest_service("/assets", ServeDir::new("assets"))
        .fallback_service(ServeDir::new("assets"))
        .layer(cors)
        .layer(DefaultBodyLimit::disable())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    println!("Server running at http://localhost:3000");
    axum::serve(listener, app).await.unwrap();
}
