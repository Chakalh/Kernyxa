#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audit;
mod db;
mod executor;
mod ollama;
mod snapshot;
mod sysinfo;

use std::sync::Mutex;
use tauri::State;

pub struct AppDb(pub Mutex<rusqlite::Connection>);

#[tauri::command]
fn verify_audit_integrity(db: State<'_, AppDb>) -> Result<audit::ChainStatus, String> {
    let conn = db.0.lock().map_err(|_| "Verrou base locale indisponible")?;
    audit::verify_chain(&conn).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_config_snapshot(
    db: State<'_, AppDb>,
    host_name: String,
    file_path: String,
    rule_id: String,
    before_content: String,
) -> Result<snapshot::SnapshotRecord, String> {
    let conn = db.0.lock().map_err(|_| "Verrou base locale indisponible")?;
    snapshot::save_snapshot(&conn, &host_name, &file_path, &rule_id, &before_content)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn execute_controlled_command(
    db: State<'_, AppDb>,
    req: executor::ExecutionRequest,
) -> Result<executor::ExecutionResponse, String> {
    // Garde-fou : aucune commande destructive hors dry-run sans confirmation explicite
    if !req.dry_run && !req.user_confirmed_elevation {
        return Err("Confirmation explicite d'élévation requise avant exécution réelle.".into());
    }
    let response = executor::run_safe(&req).await.map_err(|e| e.to_string())?;
    let conn = db.0.lock().map_err(|_| "Verrou base locale indisponible")?;
    let result_label = if req.dry_run { "dry_run" } else if response.exit_code == 0 { "compliant" } else { "failed" };
    audit::append_entry(
        &conn,
        &req.actor,
        &req.target_label,
        &req.rule_code,
        &req.framework_code,
        &req.command,
        &response.stdout,
        &response.stderr,
        result_label,
        &response.before_state,
        &response.after_state,
    )
    .map_err(|e| e.to_string())?;
    Ok(response)
}

#[tauri::command]
async fn explain_rule_with_ollama(
    config: ollama::OllamaConfig,
    rule_code: String,
    rule_title: String,
    command: String,
) -> Result<String, String> {
    ollama::explain_rule(&config, &rule_code, &rule_title, &command)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn inspect_local_system() -> Result<sysinfo::NativeSystemReport, String> {
    Ok(sysinfo::inspect_local())
}

fn main() {
    let conn = db::init_local_db().expect("Impossible d'initialiser la base SQLite locale");
    tauri::Builder::default()
        .manage(AppDb(Mutex::new(conn)))
        .invoke_handler(tauri::generate_handler![
            verify_audit_integrity,
            create_config_snapshot,
            execute_controlled_command,
            explain_rule_with_ollama,
            inspect_local_system,
        ])
        .run(tauri::generate_context!())
        .expect("Erreur au démarrage de Kernyxa");
}
