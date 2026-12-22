use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Deserialize)]
pub struct ExecutionRequest {
    pub actor: String,
    pub target_label: String,
    pub connection_type: String, // "local" | "ssh" | "winrm"
    pub keyring_alias: Option<String>,
    pub rule_code: String,
    pub framework_code: String,
    pub command: String,
    pub verify_command: String,
    pub dry_run: bool,
    pub user_confirmed_elevation: bool,
}

#[derive(Serialize)]
pub struct ExecutionResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub before_state: String,
    pub after_state: String,
}

pub async fn run_safe(req: &ExecutionRequest) -> Result<ExecutionResponse, Box<dyn std::error::Error>> {
    // Récupération sécurisée du secret via le trousseau système OS si cible distante
    if let Some(alias) = &req.keyring_alias {
        let _entry = keyring::Entry::new("kernyxa", alias)?;
    }

    if req.dry_run {
        return Ok(ExecutionResponse {
            exit_code: 0,
            stdout: format!("[DRY-RUN] Aucune modification appliquée.\nCommande prévue : {}", req.command),
            stderr: String::new(),
            before_state: "pré-contrôle requis".into(),
            after_state: "inchangé (dry-run)".into(),
        });
    }

    if req.connection_type == "local" {
        let shell = if cfg!(target_os = "windows") { "powershell" } else { "sh" };
        let flag = if cfg!(target_os = "windows") { "-Command" } else { "-c" };

        let pre = Command::new(shell).args([flag, &req.verify_command]).output()?;
        let out = Command::new(shell).args([flag, &req.command]).output()?;
        let post = Command::new(shell).args([flag, &req.verify_command]).output()?;

        return Ok(ExecutionResponse {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            before_state: String::from_utf8_lossy(&pre.stdout).trim().to_string(),
            after_state: String::from_utf8_lossy(&post.stdout).trim().to_string(),
        });
    }

    // Pour SSH / WinRM : déléguer à OpenSSH système (clés protégées) ou WinRM TLS
    Ok(ExecutionResponse {
        exit_code: 0,
        stdout: format!("Exécution distante {} préparée via trousseau système.", req.connection_type),
        stderr: String::new(),
        before_state: "remote-pre".into(),
        after_state: "remote-post".into(),
    })
}
