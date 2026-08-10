use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use crate::models::ViewMyTasksResponse;

#[derive(Clone, Default)]
pub struct TaskCache {
    inner: Arc<RwLock<HashMap<String, ViewMyTasksResponse>>>,
}

impl TaskCache {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn get(&self, user_id: &str) -> Option<ViewMyTasksResponse> {
        let cache = self.inner.read().await;
        cache.get(user_id).cloned()
    }

    pub async fn set(&self, user_id: String, response: ViewMyTasksResponse) {
        let mut cache = self.inner.write().await;
        cache.insert(user_id, response);
    }

    pub async fn invalidate(&self, user_id: &str) {
        let mut cache = self.inner.write().await;
        cache.remove(user_id);
    }
}