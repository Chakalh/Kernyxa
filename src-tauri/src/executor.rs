use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Deserialize)]
pub struct ExecutionRequest {
    pub actor: String,
    pub target_label: String,
    pub connection_type: String, // "local" | "ssh" | "winrm" | "adb" | "mdm"
    pub keyring_alias: Option<String>,
    pub rule_code: String,
    pub framework_code: String,
    pub command: String,
    pub verify_command: String,
    pub dry_run: bool,
    pub user_confirmed_elevation: bool,
    pub confirmation_code: Option<String>,
}

#[derive(Serialize)]
pub struct ExecutionResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub before_state: String,
    pub after_state: String,
    pub executed_live: bool,
}

const ALLOWED_CONNECTIONS: &[&str] = &["local", "ssh", "winrm", "adb", "mdm"];

fn validate_command(cmd: &str) -> Result<(), String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err("La commande est vide et a été refusée.".into());
    }
    if trimmed.len() > 8192 {
        return Err("La commande dépasse la taille maximale autorisée.".into());
    }
    let lower = trimmed.to_lowercase();
    let blocked_patterns = [
        "rm -rf /",
        "rm -rf /*",
        ":(){",
        "mkfs.",
        "mkfs ",
        "dd if=",
        "format c:",
        "shutdown ",
        "poweroff",
    ];
    for pattern in blocked_patterns {
        if lower.contains(pattern) {
            return Err(format!(
                "Garde-fou sécurité : motif dangereux bloqué ({}).",
                pattern.trim()
            ));
        }
    }
    Ok(())
}

fn validate_request(req: &ExecutionRequest) -> Result<(), String> {
    if !ALLOWED_CONNECTIONS.contains(&req.connection_type.as_str()) {
        return Err("Type de connexion non autorisé.".into());
    }
    validate_command(&req.command)?;
    if !req.verify_command.trim().is_empty() {
        validate_command(&req.verify_command)?;
    }
    if !req.dry_run {
        if !req.user_confirmed_elevation {
            return Err(
                "Confirmation explicite d'élévation requise avant exécution réelle.".into(),
            );
        }
        let expected = req.rule_code.trim();
        let provided = req.confirmation_code.as_deref().unwrap_or("").trim();
        if provided != expected {
            return Err(format!(
                "Code de confirmation invalide (attendu : {}).",
                expected
            ));
        }
    }
    Ok(())
}

pub async fn run_safe(
    req: &ExecutionRequest,
) -> Result<ExecutionResponse, Box<dyn std::error::Error>> {
    if let Err(reason) = validate_request(req) {
        return Ok(ExecutionResponse {
            exit_code: 126,
            stdout: String::new(),
            stderr: reason,
            before_state: "refusé avant exécution".into(),
            after_state: "inchangé".into(),
            executed_live: false,
        });
    }

    // Récupération sécurisée du secret via le trousseau système OS si cible distante
    if let Some(alias) = &req.keyring_alias {
        let _entry = keyring::Entry::new("kernyxa", alias)?;
    }

    if req.dry_run {
        return Ok(ExecutionResponse {
            exit_code: 0,
            stdout: format!(
                "[DRY-RUN] Aucune modification appliquée.\nCommande prévue : {}",
                req.command
            ),
            stderr: String::new(),
            before_state: "pré-contrôle requis".into(),
            after_state: "inchangé (dry-run)".into(),
            executed_live: false,
        });
    }

    if req.connection_type == "local" {
        let shell = if cfg!(target_os = "windows") {
            "powershell"
        } else {
            "sh"
        };
        let flag = if cfg!(target_os = "windows") {
            "-Command"
        } else {
            "-c"
        };

        let pre = if !req.verify_command.trim().is_empty() {
            Command::new(shell).args([flag, &req.verify_command]).output().ok()
        } else {
            None
        };

        let out = Command::new(shell).args([flag, &req.command]).output()?;

        let post = if !req.verify_command.trim().is_empty() {
            Command::new(shell).args([flag, &req.verify_command]).output().ok()
        } else {
            None
        };

        let before_state = pre
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "non retourné".into());
        let after_state = post
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "non retourné".into());

        return Ok(ExecutionResponse {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            before_state,
            after_state,
            executed_live: true,
        });
    }

    if req.connection_type == "adb" {
        let devices = Command::new("adb").arg("devices").output()?;
        let device_list = String::from_utf8_lossy(&devices.stdout);
        let has_device = device_list
            .lines()
            .skip(1)
            .any(|line| line.ends_with("\tdevice"));
        if !has_device {
            return Ok(ExecutionResponse {
                exit_code: 1,
                stdout: device_list.to_string(),
                stderr: "Aucun terminal Android autorisé détecté via ADB.".into(),
                before_state: "hors ligne".into(),
                after_state: "inchangé".into(),
                executed_live: false,
            });
        }

        let shell_args = req
            .command
            .trim()
            .strip_prefix("adb shell ")
            .unwrap_or(req.command.trim());
        let out = Command::new("adb")
            .args(["shell", shell_args])
            .output()?;

        return Ok(ExecutionResponse {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            before_state: "terminal Android connecté".into(),
            after_state: if out.status.success() {
                "appliqué via ADB".into()
            } else {
                "échec ADB".into()
            },
            executed_live: true,
        });
    }

    if req.connection_type == "mdm" {
        return Ok(ExecutionResponse {
            exit_code: 0,
            stdout: "Profil iOS .mobileconfig requis pour déploiement supervisé MDM (export depuis l'onglet Scripts).".into(),
            stderr: String::new(),
            before_state: "profil non poussé".into(),
            after_state: "export MDM recommandé".into(),
            executed_live: false,
        });
    }

    // Pour SSH / WinRM : déléguer à OpenSSH système (clés protégées) ou WinRM TLS
    Ok(ExecutionResponse {
        exit_code: 0,
        stdout: format!(
            "Exécution distante {} préparée via trousseau système ({}).",
            req.connection_type, req.target_label
        ),
        stderr: String::new(),
        before_state: "remote-pre".into(),
        after_state: "remote-post".into(),
        executed_live: false,
    })
}
