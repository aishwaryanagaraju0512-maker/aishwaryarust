use argon2::{
    password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
    Argon2,
};
use sqlx::MySqlPool;
use uuid::Uuid;

pub async fn seed_database(pool: &MySqlPool) -> Result<(), sqlx::Error> {
    let argon2 = Argon2::default();

    let admin_exists = sqlx::query!("SELECT id FROM users WHERE email = 'admin@example.com'")
        .fetch_optional(pool)
        .await?;

    if admin_exists.is_none() {
        let salt = SaltString::generate(&mut OsRng);
        let hashed_pw = argon2
            .hash_password(b"admin123", &salt)
            .unwrap()
            .to_string();
        let now = chrono::Utc::now().to_rfc3339();

        sqlx::query!(
            "INSERT INTO users (id, full_name, email, hashed_password, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            Uuid::new_v4().to_string(),
            "System Admin",
            "admin@example.com",
            hashed_pw,
            "admin",
            now,
            now
        )
            .execute(pool)
            .await?;
    }

    let bond_exists = sqlx::query!("SELECT id FROM users WHERE email = 'jamesbond@example.com'")
        .fetch_optional(pool)
        .await?;

    if bond_exists.is_none() {
        let salt = SaltString::generate(&mut OsRng);
        let hashed_pw = argon2
            .hash_password(b"bond007", &salt)
            .unwrap()
            .to_string();
        let now = chrono::Utc::now().to_rfc3339();

        sqlx::query!(
            "INSERT INTO users (id, full_name, email, hashed_password, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            Uuid::new_v4().to_string(),
            "James Bond",
            "jamesbond@example.com",
            hashed_pw,
            "staff",
            now,
            now
        )
            .execute(pool)
            .await?;
    }

    Ok(())
}