use serde::Serialize;
use std::env;
use std::process::Command;

#[derive(Serialize)]
pub struct NativeCheck {
    pub id: String,
    pub category: String,
    pub label: String,
    pub status: String, // "pass" | "warn" | "info"
    pub value: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct NativeSystemReport {
    pub os_family: String,
    pub os_label: String,
    pub arch: String,
    pub hostname: String,
    pub cpu_cores: usize,
    pub is_elevated: bool,
    pub checks: Vec<NativeCheck>,
}

fn run_readonly(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn detect_elevated() -> bool {
    #[cfg(unix)]
    {
        run_readonly("id", &["-u"]).map(|u| u == "0").unwrap_or(false)
    }
    #[cfg(windows)]
    {
        run_readonly("net", &["session"]).is_some()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

pub fn inspect_local() -> NativeSystemReport {
    let os_family = env::consts::OS.to_string();
    let arch = env::consts::ARCH.to_string();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let is_elevated = detect_elevated();

    let hostname = run_readonly("hostname", &[]).unwrap_or_else(|| "inconnu".into());

    let os_label = match env::consts::OS {
        "macos" => {
            let name = run_readonly("sw_vers", &["-productName"]).unwrap_or_else(|| "macOS".into());
            let ver = run_readonly("sw_vers", &["-productVersion"]).unwrap_or_default();
            format!("{} {}", name, ver).trim().to_string()
        }
        "linux" => run_readonly("uname", &["-sr"]).unwrap_or_else(|| "Linux".into()),
        "windows" => run_readonly(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "[System.Environment]::OSVersion.VersionString",
            ],
        )
        .unwrap_or_else(|| "Windows".into()),
        other => other.to_string(),
    };

    let mut checks = vec![
        NativeCheck {
            id: "native-privilege".into(),
            category: "Privilèges".into(),
            label: "Niveau de privilège du processus".into(),
            status: if is_elevated { "warn" } else { "pass" }.into(),
            value: if is_elevated {
                "Élevé (root / admin)".into()
            } else {
                "Standard (moindre privilège)".into()
            },
            detail: if is_elevated {
                "L'application s'exécute avec privilèges élevés. Préférez le lancement standard hors application."
                    .into()
            } else {
                "Conforme au principe de moindre privilège.".into()
            },
        },
        NativeCheck {
            id: "native-hostname".into(),
            category: "Système".into(),
            label: "Hôte local détecté".into(),
            status: "info".into(),
            value: format!("{} ({})", hostname, arch),
            detail: format!("{} · {} cœur(s) logique(s)", os_label, cpu_cores),
        },
    ];

    if env::consts::OS == "macos" {
        if let Some(fv) = run_readonly("fdesetup", &["status"]) {
            let ok = fv.to_lowercase().contains("on");
            checks.push(NativeCheck {
                id: "mac-filevault".into(),
                category: "Chiffrement".into(),
                label: "FileVault (chiffrement disque)".into(),
                status: if ok { "pass" } else { "warn" }.into(),
                value: fv,
                detail: "Vérification en lecture seule via fdesetup status.".into(),
            });
        }
        if let Some(fw) = run_readonly(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"],
        ) {
            let ok = fw.to_lowercase().contains("enabled");
            checks.push(NativeCheck {
                id: "mac-firewall".into(),
                category: "Réseau".into(),
                label: "Pare-feu applicatif macOS (ALF)".into(),
                status: if ok { "pass" } else { "warn" }.into(),
                value: fw,
                detail: "Vérification en lecture seule via socketfilterfw.".into(),
            });
        }
        if let Some(gk) = run_readonly("spctl", &["--status"]) {
            let ok = gk.to_lowercase().contains("enabled");
            checks.push(NativeCheck {
                id: "mac-gatekeeper".into(),
                category: "Politique".into(),
                label: "Gatekeeper".into(),
                status: if ok { "pass" } else { "warn" }.into(),
                value: gk,
                detail: "Contrôle des signatures logicielles macOS.".into(),
            });
        }
    } else if env::consts::OS == "linux" {
        if let Some(kptr) = run_readonly("sysctl", &["-n", "kernel.kptr_restrict"]) {
            let ok = kptr == "1" || kptr == "2";
            checks.push(NativeCheck {
                id: "lnx-kptr".into(),
                category: "Noyau".into(),
                label: "kernel.kptr_restrict".into(),
                status: if ok { "pass" } else { "warn" }.into(),
                value: kptr,
                detail: "Masquage des adresses noyau (recommandé ANSSI : 2).".into(),
            });
        }
        if let Some(ipfwd) = run_readonly("sysctl", &["-n", "net.ipv4.ip_forward"]) {
            checks.push(NativeCheck {
                id: "lnx-ipfwd".into(),
                category: "Réseau".into(),
                label: "net.ipv4.ip_forward".into(),
                status: if ipfwd == "0" { "pass" } else { "info" }.into(),
                value: ipfwd,
                detail: "Routage IPv4 désactivé sur hôte standard (0).".into(),
            });
        }
    }

    NativeSystemReport {
        os_family,
        os_label,
        arch,
        hostname,
        cpu_cores,
        is_elevated,
        checks,
    }
}
