use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;

use crate::models::RadioRecord;

pub struct AppState {
    pub api_token: String,
    pub radios: RwLock<HashMap<String, RadioRecord>>,
}

impl AppState {
    pub fn new(api_token: String) -> Self {
        Self { api_token, radios: RwLock::new(HashMap::new()) }
    }
}

pub type SharedState = Arc<AppState>;
