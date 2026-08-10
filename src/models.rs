use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct User {
    pub id: String,
    pub full_name: String,
    pub email: String,
    pub hashed_password: String,
    pub role: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Task {
    pub id: String,
    pub title: String,
    pub description: String,
    pub status: String,
    pub priority: String,
    pub created_by_id: String,
    pub assigned_to_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct LoginChallenge {
    pub id: String,
    pub user_id: String,
    pub code: String,
    pub is_used: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct EmailLog {
    pub id: String,
    pub recipient_email: String,
    pub code: String,
    pub created_at: String,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub login_challenge_id: String,
    pub message: String,
}

#[derive(Deserialize)]
pub struct Verify2FARequest {
    pub login_challenge_id: String,
    pub code: String,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
}

#[derive(Deserialize)]
pub struct CreateTaskRequest {
    pub title: String,
    pub description: String,
    pub priority: String,
}

#[derive(Deserialize)]
pub struct AssignTaskRequest {
    pub assigned_to_email: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct UserSummary {
    pub email: String,
    pub role: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TaskResponseItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub priority: String,
    pub assigned_to: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TaskSummary {
    pub total_assigned_tasks: usize,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CacheInfo {
    pub hit: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ViewMyTasksResponse {
    pub user: UserSummary,
    pub tasks: Vec<TaskResponseItem>,
    pub summary: TaskSummary,
    pub cache: CacheInfo,
}