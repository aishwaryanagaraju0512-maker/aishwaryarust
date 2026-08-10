use axum::{
    routing::{get, post},
    Router,
};
use sqlx::mysql::MySqlPoolOptions;
use std::net::SocketAddr;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

mod auth;
mod cache;
mod db;
mod handlers;
mod models;

use handlers::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();

    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .init();

    let db_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set in .env file");

    let pool = MySqlPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await?;

    let state = AppState {
        pool,
        cache: cache::TaskCache::new(),
    };

    let app = Router::new()
        .route("/seed/users", post(seed_users_handler))
        .route("/auth/login", post(login_handler))
        .route("/dev/email-logs/latest", get(get_latest_email_log))
        .route("/auth/verify-2fa", post(verify_2fa_handler))
        .route("/tasks", post(create_task_handler))
        .route("/tasks/:id/assign", post(assign_task_handler))
        .route("/tasks/view-my-tasks", get(view_my_tasks_handler))
        .with_state(state);

    let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".to_string());
    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;

    println!("Server running on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}