export type DesktopPlatformId = 'windows' | 'macos' | 'linux';

export function getInstallScript(platform: DesktopPlatformId): {
  filename: string;
  mimeType: string;
  content: string;
} {
  if (platform === 'windows') {
    return {
      filename: 'install-kernyxa.ps1',
      mimeType: 'text/plain;charset=utf-8',
      content: `# Kernyxa — Script d'installation et compilation native Windows (Tauri v2)
# Cibles générées : .msi et .exe (NSIS)
# Exécuter dans PowerShell depuis la racine du dépôt kernyxa

$ErrorActionPreference = "Stop"

Write-Host "==> Vérification des prérequis (Node.js, Rust, Cargo)..." -ForegroundColor Cyan
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw "Node.js >= 20 est requis. Installez-le via : winget install OpenJS.NodeJS.LTS"
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "Rust/Cargo est requis. Installez-le via : winget install Rustlang.Rustup"
}

Write-Host "==> Installation des dépendances npm..." -ForegroundColor Cyan
npm install

Write-Host "==> Vérification de la cible MSVC x86_64..." -ForegroundColor Cyan
rustup target add x86_64-pc-windows-msvc

Write-Host "==> Compilation des paquets Windows (.msi / .exe NSIS)..." -ForegroundColor Cyan
npx tauri build --target x86_64-pc-windows-msvc --bundles msi,nsis

Write-Host ""
Write-Host "Build terminé !" -ForegroundColor Green
Write-Host "Installeurs disponibles dans : src-tauri\\target\\x86_64-pc-windows-msvc\\release\\bundle\\"
`,
    };
  }

  if (platform === 'macos') {
    return {
      filename: 'install-kernyxa-macos.sh',
      mimeType: 'text/x-shellscript;charset=utf-8',
      content: `#!/usr/bin/env bash
# Kernyxa — Script d'installation et compilation native macOS (Tauri v2)
# Cible générée : .dmg universel (Apple Silicon + Intel)
set -euo pipefail

echo "==> Vérification des prérequis (Xcode CLI Tools, Node.js, Rust)..."
if ! xcode-select -p >/dev/null 2>&1; then
  echo "Installation des outils en ligne de commande Xcode..."
  xcode-select --install
  exit 1
fi
command -v node >/dev/null 2>&1 || { echo "Node.js >= 20 requis (brew install node)"; exit 1; }
command -v rustup >/dev/null 2>&1 || { echo "Rust requis : curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; exit 1; }

echo "==> Ajout des cibles Apple Silicon & Intel..."
rustup target add aarch64-apple-darwin x86_64-apple-darwin

echo "==> Installation des dépendances npm..."
npm install

echo "==> Compilation du paquet universel macOS (.dmg)..."
npx tauri build --target universal-apple-darwin --bundles dmg

echo ""
echo "Build terminé !"
echo "Installeur disponible dans : src-tauri/target/universal-apple-darwin/release/bundle/dmg/"
`,
    };
  }

  return {
    filename: 'install-kernyxa-linux.sh',
    mimeType: 'text/x-shellscript;charset=utf-8',
    content: `#!/usr/bin/env bash
# Kernyxa — Script d'installation et compilation native Linux (Tauri v2)
# Cibles générées : .AppImage et .deb (dépendances issues de src-tauri/tauri.conf.json)
set -euo pipefail

echo "==> Installation des dépendances système (si apt/dnf/pacman détecté)..."
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev pkg-config build-essential openssh-client
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel librsvg2-devel openssl-devel openssh-clients gcc-c++
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -S --needed webkit2gtk-4.1 gtk3 libayatana-appindicator librsvg openssl openssh base-devel
else
  echo "Gestionnaire de paquets non reconnu : installez webkit2gtk-4.1, gtk3 et openssh-client manuellement."
fi

command -v node >/dev/null 2>&1 || { echo "Node.js >= 20 est requis."; exit 1; }
command -v cargo >/dev/null 2>&1 || { echo "Rust est requis : curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; exit 1; }

echo "==> Installation des dépendances npm..."
npm install

echo "==> Compilation des paquets Linux (.AppImage / .deb)..."
npx tauri build --bundles appimage,deb

echo ""
echo "Build terminé !"
echo "Paquets disponibles dans : src-tauri/target/release/bundle/"
`,
  };
}

export function triggerScriptDownload(platform: DesktopPlatformId) {
  const { filename, mimeType, content } = getInstallScript(platform);
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  return filename;
}
