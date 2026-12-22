use chrono::Utc;
use rusqlite::{params, Connection, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Serialize)]
pub struct ChainStatus {
    pub valid: bool,
    pub checked_count: usize,
    pub broken_at_index: Option<i64>,
}

fn hash_payload(payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
pub fn append_entry(
    conn: &Connection,
    actor: &str,
    target: &str,
    rule_code: &str,
    framework_code: &str,
    command: &str,
    stdout: &str,
    stderr: &str,
    result: &str,
    before_state: &str,
    after_state: &str,
) -> Result<()> {
    let prev_hash: String = conn
        .query_row(
            "SELECT entry_hash FROM audit_logs ORDER BY idx DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap_or_else(|_| GENESIS.to_string());

    let timestamp = Utc::now().to_rfc3339();
    let canonical = [
        timestamp.as_str(),
        actor,
        target,
        rule_code,
        framework_code,
        command,
        result,
        before_state,
        after_state,
        prev_hash.as_str(),
    ]
    .join("|");
    let entry_hash = hash_payload(&canonical);

    conn.execute(
        "INSERT INTO audit_logs (
            timestamp, actor, target, rule_code, framework_code,
            command, stdout, stderr, result, before_state, after_state,
            prev_hash, entry_hash
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![
            timestamp,
            actor,
            target,
            rule_code,
            framework_code,
            command,
            stdout,
            stderr,
            result,
            before_state,
            after_state,
            prev_hash,
            entry_hash
        ],
    )?;
    Ok(())
}

pub fn verify_chain(conn: &Connection) -> Result<ChainStatus> {
    let mut stmt = conn.prepare(
        "SELECT idx, timestamp, actor, target, rule_code, framework_code,
                command, result, before_state, after_state, prev_hash, entry_hash
         FROM audit_logs ORDER BY idx ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, String>(9)?,
            row.get::<_, String>(10)?,
            row.get::<_, String>(11)?,
        ))
    })?;

    let mut expected_prev = GENESIS.to_string();
    let mut count = 0usize;
    for row in rows {
        let (idx, ts, actor, target, rc, fc, cmd, res, bef, aft, prev, hash) = row?;
        count += 1;
        if prev != expected_prev {
            return Ok(ChainStatus {
                valid: false,
                checked_count: count,
                broken_at_index: Some(idx),
            });
        }
        let canonical = [ts, actor, target, rc, fc, cmd, res, bef, aft, prev].join("|");
        if hash_payload(&canonical) != hash {
            return Ok(ChainStatus {
                valid: false,
                checked_count: count,
                broken_at_index: Some(idx),
            });
        }
        expected_prev = hash;
    }

    Ok(ChainStatus {
        valid: true,
        checked_count: count,
        broken_at_index: None,
    })
}
