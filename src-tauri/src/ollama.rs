use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
pub struct OllamaConfig {
    pub enabled: bool,
    pub base_url: String,
    pub model: String,
    pub timeout_sec: u64,
}

pub async fn explain_rule(
    config: &OllamaConfig,
    rule_code: &str,
    rule_title: &str,
    command: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    if !config.enabled {
        return Err("Le connecteur local Ollama est désactivé par défaut.".into());
    }

    // Garde-fou strict : autoriser uniquement les adresses loopback locales
    if !(config.base_url.starts_with("http://127.0.0.1")
        || config.base_url.starts_with("http://localhost"))
    {
        return Err("Sécurité : seule une instance Ollama locale (loopback) est autorisée.".into());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.timeout_sec.clamp(5, 120)))
        .build()?;

    let url = format!("{}/api/generate", config.base_url.trim_end_matches('/'));
    let payload = serde_json::json!({
        "model": config.model,
        "stream": false,
        "prompt": format!(
            "Explique en français de manière concise la règle de hardening {} ({}) : risque, impact et vérification. Commande : {}",
            rule_code, rule_title, command
        )
    });

    let res = client.post(url).json(&payload).send().await?;
    let body: serde_json::Value = res.json().await?;
    Ok(body["response"]
        .as_str()
        .unwrap_or("Aucune réponse reçue.")
        .to_string())
}
