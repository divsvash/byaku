use serde::{Deserialize, Serialize};

/// A single stored credential / secret note.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Entry {
    pub fn new(name: String) -> Self {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            category: String::new(),
            created_at: now,
            updated_at: now,
        }
    }
}

/// A vault operation — the "transaction" stored inside each block.
/// The vault state is the result of replaying all ops in chain order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Op {
    /// Genesis block marker — carries no data.
    Init,
    Add(Entry),
    Update(Entry),
    Delete { id: String },
}
