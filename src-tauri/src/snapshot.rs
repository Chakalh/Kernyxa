use chrono::Utc;
use rusqlite::{params, Connection, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Serialize)]
pub struct SnapshotRecord {
    pub id: String,
    pub sha256: String,
    pub created_at: String,
}

pub fn save_snapshot(
    conn: &Connection,
    host_name: &str,
    file_path: &str,
    rule_id: &str,
    before_content: &str,
) -> Result<SnapshotRecord> {
    let id = format!("snap-{}", Uuid::new_v4().simple());
    let created_at = Utc::now().to_rfc3339();

    let mut hasher = Sha256::new();
    hasher.update(before_content.as_bytes());
    let sha256 = hex::encode(hasher.finalize());

    conn.execute(
        "INSERT INTO snapshots (id, host_name, file_path, rule_id, sha256, before_content, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, host_name, file_path, rule_id, sha256, before_content, created_at],
    )?;

    Ok(SnapshotRecord {
        id,
        sha256,
        created_at,
    })
}
