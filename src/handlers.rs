use axum::{
    extract::State,
    http::StatusCode,
    Json,
};
use argon2::{
    password_hash::PasswordVerifier,
    Argon2, PasswordHash,
};
use rand::Rng;
use sqlx::MySqlPool;
use uuid::Uuid;

use crate::{
    auth::{create_jwt, Claims},
    cache::TaskCache,
    models::*,
};

#[derive(Clone)]
pub struct AppState {
    pub pool: MySqlPool,
    pub cache: TaskCache,
}

pub async fn seed_users_handler(State(state): State<AppState>) -> Result<StatusCode, StatusCode> {
    crate::db::seed_database(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::CREATED)
}

pub async fn login_handler(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, StatusCode> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = ?")
        .bind(&payload.email)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let parsed_hash = PasswordHash::new(&user.hashed_password)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if Argon2::default()
        .verify_password(payload.password.as_bytes(), &parsed_hash)
        .is_err()
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let code: u32 = rand::thread_rng().gen_range(100000..999999);
    let code_str = code.to_string();
    let challenge_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query!(
        "INSERT INTO login_challenges (id, user_id, code, is_used, created_at) VALUES (?, ?, ?, ?, ?)",
        challenge_id,
        user.id,
        code_str,
        false,
        now
    )
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    sqlx::query!(
        "INSERT INTO email_logs (id, recipient_email, code, created_at) VALUES (?, ?, ?, ?)",
        Uuid::new_v4().to_string(),
        user.email,
        code_str,
        now
    )
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(LoginResponse {
        login_challenge_id: challenge_id,
        message: "2FA challenge generated. Check dev email log.".to_string(),
    }))
}

pub async fn get_latest_email_log(
    State(state): State<AppState>,
) -> Result<Json<EmailLog>, StatusCode> {
    let log = sqlx::query_as::<_, EmailLog>(
        "SELECT * FROM email_logs ORDER BY created_at DESC LIMIT 1",
    )
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    Ok(Json(log))
}

pub async fn verify_2fa_handler(
    State(state): State<AppState>,
    Json(payload): Json<Verify2FARequest>,
) -> Result<Json<TokenResponse>, StatusCode> {
    let challenge = sqlx::query_as::<_, LoginChallenge>(
        "SELECT * FROM login_challenges WHERE id = ? AND is_used = 0",
    )
        .bind(&payload.login_challenge_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;

    if challenge.code != payload.code {
        return Err(StatusCode::UNAUTHORIZED);
    }

    sqlx::query!(
        "UPDATE login_challenges SET is_used = 1 WHERE id = ?",
        payload.login_challenge_id
    )
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = ?")
        .bind(&challenge.user_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let token = create_jwt(&user.id, &user.email, &user.role)?;

    Ok(Json(TokenResponse {
        access_token: token,
        token_type: "Bearer".to_string(),
    }))
}

pub async fn create_task_handler(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateTaskRequest>,
) -> Result<Json<Task>, StatusCode> {
    if claims.role != "admin" {
        return Err(StatusCode::FORBIDDEN);
    }

    let task_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query!(
        "INSERT INTO tasks (id, title, description, status, priority, created_by_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        task_id,
        payload.title,
        payload.description,
        "todo",
        payload.priority,
        claims.sub,
        now,
        now
    )
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let task = sqlx::query_as::<_, Task>("SELECT * FROM tasks WHERE id = ?")
        .bind(&task_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(task))
}

pub async fn assign_task_handler(
    State(state): State<AppState>,
    claims: Claims,
    axum::extract::Path(task_id): axum::extract::Path<String>,
    Json(payload): Json<AssignTaskRequest>,
) -> Result<Json<Task>, StatusCode> {
    if claims.role != "admin" {
        return Err(StatusCode::FORBIDDEN);
    }

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = ?")
        .bind(&payload.assigned_to_email)
        .fetch_optional(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query!(
        "UPDATE tasks SET assigned_to_id = ?, updated_at = ? WHERE id = ?",
        user.id,
        now,
        task_id
    )
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.cache.invalidate(&user.id).await;

    let updated_task = sqlx::query_as::<_, Task>("SELECT * FROM tasks WHERE id = ?")
        .bind(&task_id)
        .fetch_one(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(updated_task))
}

pub async fn view_my_tasks_handler(
    State(state): State<AppState>,
    claims: Claims,
) -> Result<Json<ViewMyTasksResponse>, StatusCode> {
    if let Some(mut cached) = state.cache.get(&claims.sub).await {
        cached.cache.hit = true;
        return Ok(Json(cached));
    }

    let tasks = sqlx::query_as::<_, Task>("SELECT * FROM tasks WHERE assigned_to_id = ?")
        .bind(&claims.sub)
        .fetch_all(&state.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let task_items: Vec<TaskResponseItem> = tasks
        .into_iter()
        .map(|t| TaskResponseItem {
            id: t.id,
            title: t.title,
            status: t.status,
            priority: t.priority,
            assigned_to: claims.email.clone(),
        })
        .collect();

    let response = ViewMyTasksResponse {
        user: UserSummary {
            email: claims.email.clone(),
            role: claims.role.clone(),
        },
        summary: TaskSummary {
            total_assigned_tasks: task_items.len(),
        },
        tasks: task_items,
        cache: CacheInfo { hit: false },
    };

    state.cache.set(claims.sub, response.clone()).await;

    Ok(Json(response))
}