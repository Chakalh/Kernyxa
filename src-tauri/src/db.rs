use rusqlite::{Connection, Result};
use std::path::PathBuf;

pub fn db_path() -> PathBuf {
    let base = dirs_next_fallback();
    std::fs::create_dir_all(&base).ok();
    base.join("kernyxa_local.db")
}

fn dirs_next_fallback() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".local/share/kernyxa")
    } else if let Ok(appdata) = std::env::var("APPDATA") {
        PathBuf::from(appdata).join("Kernyxa")
    } else {
        PathBuf::from("./data")
    }
}

pub fn init_local_db() -> Result<Connection> {
    let conn = Connection::open(db_path())?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS frameworks (
            id TEXT PRIMARY KEY,
            code TEXT NOT NULL,
            name TEXT NOT NULL,
            family TEXT NOT NULL,
            version TEXT NOT NULL,
            publisher TEXT NOT NULL,
            description TEXT NOT NULL,
            default_os_targets TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            code TEXT NOT NULL,
            framework_id TEXT NOT NULL REFERENCES frameworks(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            criticality TEXT NOT NULL,
            os_targets TEXT NOT NULL,
            description TEXT NOT NULL,
            risk_description TEXT NOT NULL,
            potential_impact TEXT NOT NULL,
            apply_command TEXT NOT NULL,
            verify_command TEXT NOT NULL,
            rollback_command TEXT NOT NULL,
            status TEXT NOT NULL,
            waiver_json TEXT,
            last_checked_at TEXT
        );

        CREATE TABLE IF NOT EXISTS snapshots (
            id TEXT PRIMARY KEY,
            host_name TEXT NOT NULL,
            file_path TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            before_content TEXT NOT NULL,
            after_content TEXT,
            created_at TEXT NOT NULL,
            restored_at TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            idx INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            target TEXT NOT NULL,
            rule_code TEXT NOT NULL,
            framework_code TEXT NOT NULL,
            command TEXT NOT NULL,
            stdout TEXT NOT NULL,
            stderr TEXT NOT NULL,
            result TEXT NOT NULL,
            before_state TEXT NOT NULL,
            after_state TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
        ",
    )?;
    Ok(conn)
}
