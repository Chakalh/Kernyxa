import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  Globe,
  Laptop,
  Monitor,
  Share,
  Smartphone,
  Terminal,
  X,
} from 'lucide-react';
import type { DetectedPlatform } from '../../hooks/usePWAInstall';
import {
  triggerScriptDownload,
  type DesktopPlatformId,
} from '../../utils/installScripts';

type InstallTab = 'pwa' | 'windows' | 'macos' | 'linux' | 'mobile';

interface InstallModalProps {
  open: boolean;
  onClose: () => void;
  detectedPlatform: DetectedPlatform;
  isPWAInstallable: boolean;
  isPWAInstalled: boolean;
  isIOS: boolean;
  onTriggerPWAInstall: () => Promise<boolean>;
  onNotify?: (message: string) => void;
}

const TABS: {
  id: InstallTab;
  label: string;
  sublabel: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'pwa', label: 'Web / PWA', sublabel: 'Hors ligne', icon: Globe },
  { id: 'windows', label: 'Windows', sublabel: '.msi / .exe', icon: Monitor },
  { id: 'macos', label: 'macOS', sublabel: '.dmg univ.', icon: Laptop },
  { id: 'linux', label: 'Linux', sublabel: '.AppImage / .deb', icon: Terminal },
  { id: 'mobile', label: 'Mobile', sublabel: 'iOS / Android', icon: Smartphone },
];

function initialTabForPlatform(platform: DetectedPlatform): InstallTab {
  if (platform === 'windows') return 'windows';
  if (platform === 'macos') return 'macos';
  if (platform === 'linux') return 'linux';
  if (platform === 'ios' || platform === 'android') return 'mobile';
  return 'pwa';
}

const CommandBlock: React.FC<{
  label: string;
  code: string;
  id: string;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
}> = ({ label, code, id, copiedId, onCopy }) => {
  const copied = copiedId === id;
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
          {label}
        </span>
        <button
          type="button"
          onClick={() => onCopy(id, code)}
          className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-500" />
              Copié
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              Copier
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto rounded-md border border-slate-200 bg-[#0b0f14] p-3 font-mono text-[11px] leading-relaxed text-slate-200 dark:border-slate-800">
        <code>{code}</code>
      </pre>
    </div>
  );
};

export const InstallModal: React.FC<InstallModalProps> = ({
  open,
  onClose,
  detectedPlatform,
  isPWAInstallable,
  isPWAInstalled,
  isIOS,
  onTriggerPWAInstall,
  onNotify,
}) => {
  const [activeTab, setActiveTab] = useState<InstallTab>(() =>
    initialTabForPlatform(detectedPlatform),
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [installingPWA, setInstallingPWA] = useState(false);

  useEffect(() => {
    if (open) {
      setActiveTab(initialTabForPlatform(detectedPlatform));
    }
  }, [open, detectedPlatform]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleCopy = (id: string, text: string) => {
    void navigator.clipboard?.writeText(text).then(() => {
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((current) => (current === id ? null : current));
      }, 1800);
    });
  };

  const handleDownloadScript = (platform: DesktopPlatformId) => {
    const filename = triggerScriptDownload(platform);
    onNotify?.(`Script ${filename} téléchargé.`);
  };

  const handlePWAInstall = async () => {
    setInstallingPWA(true);
    try {
      const ok = await onTriggerPWAInstall();
      if (ok) {
        onNotify?.('Kernyxa a été installé sur cet appareil.');
      }
    } finally {
      setInstallingPWA(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-[1px]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="install-modal-title"
    >
      <div
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-slate-200 bg-white shadow-xl dark:border-slate-800 dark:bg-[#111720]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="space-y-0.5">
            <h2
              id="install-modal-title"
              className="font-display text-base font-semibold text-slate-900 dark:text-slate-100"
            >
              Installation multi-plateformes
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Installez Kernyxa en application hors ligne (PWA) ou compilez le paquet natif Tauri v2 pour votre système.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer la fenêtre d'installation"
            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Platform selector tabs */}
        <div className="grid grid-cols-2 gap-1.5 border-b border-slate-200 bg-slate-50/70 p-3 sm:grid-cols-5 dark:border-slate-800 dark:bg-[#0b0f14]/60">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            const isDetected =
              (tab.id === 'windows' && detectedPlatform === 'windows') ||
              (tab.id === 'macos' && detectedPlatform === 'macos') ||
              (tab.id === 'linux' && detectedPlatform === 'linux') ||
              (tab.id === 'mobile' &&
                (detectedPlatform === 'ios' || detectedPlatform === 'android')) ||
              (tab.id === 'pwa' && detectedPlatform === 'web');

            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`relative flex flex-col items-start rounded-md border px-2.5 py-2 text-left transition-colors ${
                  active
                    ? 'border-blue-500/60 bg-white text-blue-700 shadow-xs dark:border-blue-500/60 dark:bg-[#111720] dark:text-blue-300'
                    : 'border-transparent text-slate-600 hover:bg-white/80 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
                }`}
              >
                <div className="flex w-full items-center justify-between gap-1">
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  {isDetected && (
                    <span className="h-1.5 w-1.5 rounded-full bg-blue-500" title="Plateforme détectée" />
                  )}
                </div>
                <span className="mt-1.5 text-xs font-semibold leading-none">{tab.label}</span>
                <span className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">
                  {tab.sublabel}
                </span>
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-5 py-5 space-y-5">
          {/* Quick PWA direct banner when prompt is available and user is on a desktop tab */}
          {activeTab !== 'pwa' && isPWAInstallable && !isPWAInstalled && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-blue-200 bg-blue-50/70 px-3.5 py-2.5 text-xs dark:border-blue-900/60 dark:bg-blue-950/30">
              <span className="text-blue-900 dark:text-blue-200">
                Installation rapide disponible sans compilation via le navigateur.
              </span>
              <button
                type="button"
                disabled={installingPWA}
                onClick={() => void handlePWAInstall()}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" />
                {installingPWA ? 'Installation…' : 'Installer en PWA'}
              </button>
            </div>
          )}

          {activeTab === 'pwa' && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Application Web Progressive (hors ligne)
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Compatible Chrome, Edge, Brave, Arc, Opera et Safari. Fonctionne en fenêtre autonome avec mise en cache locale complète.
                </p>
              </div>

              {isPWAInstalled ? (
                <div className="flex items-center gap-2.5 rounded-md border border-emerald-200 bg-emerald-50/70 p-3.5 text-xs text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  Kernyxa s’exécute déjà en mode application installée (standalone).
                </div>
              ) : isPWAInstallable ? (
                <div className="flex flex-wrap items-center justify-between gap-4 rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0b0f14]/80">
                  <div className="space-y-0.5 text-xs">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      Prêt pour l’installation directe
                    </div>
                    <div className="text-slate-500 dark:text-slate-400">
                      Ajoute Kernyxa à votre lanceur d’applications et au menu Démarrer / Dock.
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={installingPWA}
                    onClick={() => void handlePWAInstall()}
                    className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60 whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {installingPWA ? 'Installation…' : 'Installer maintenant'}
                  </button>
                </div>
              ) : (
                <div className="rounded-md border border-slate-200 bg-slate-50 p-4 space-y-2 text-xs text-slate-700 dark:border-slate-800 dark:bg-[#0b0f14]/80 dark:text-slate-300">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    Installation manuelle depuis le navigateur
                  </div>
                  <ol className="list-decimal space-y-1 pl-4 text-slate-600 dark:text-slate-400">
                    <li>Ouvrez Kernyxa dans Chrome, Edge, Brave ou Safari.</li>
                    <li>
                      Cliquez sur l’icône d’installation dans la barre d’adresse ou dans le menu du navigateur (« Installer Kernyxa »).
                    </li>
                    <li>Confirmez pour lancer Kernyxa dans sa propre fenêtre hors ligne.</li>
                  </ol>
                </div>
              )}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
                {[
                  ['Fenêtre dédiée', 'Sans barre d’adresse ni onglets'],
                  ['100 % local', 'Données conservées dans le navigateur'],
                  ['Mises à jour auto', 'Service worker en arrière-plan'],
                ].map(([title, desc]) => (
                  <div
                    key={title}
                    className="rounded-md border border-slate-200 p-3 dark:border-slate-800"
                  >
                    <div className="font-medium text-slate-900 dark:text-slate-100">{title}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      {desc}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'windows' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Windows 10 / 11 (x86_64 & ARM64)
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Génère les installeurs natifs <span className="font-mono">.msi</span> et <span className="font-mono">.exe</span> (NSIS) depuis le backend Rust <span className="font-mono">src-tauri/</span>.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDownloadScript('windows')}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" />
                  Télécharger .ps1
                </button>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0b0f14]/60 dark:text-slate-400">
                Prérequis : Node.js ≥ 20, Rust (<span className="font-mono">rustup</span>), Visual Studio Build Tools C++ et WebView2 (préinstallé sur Windows 11).
              </div>

              <CommandBlock
                id="win-x64"
                label="Compiler pour Windows x86_64 (.msi et .exe)"
                code={`npm install\nrustup target add x86_64-pc-windows-msvc\nnpx tauri build --target x86_64-pc-windows-msvc --bundles msi,nsis`}
                copiedId={copiedId}
                onCopy={handleCopy}
              />

              <CommandBlock
                id="win-arm64"
                label="Exécuter le script PowerShell téléchargé"
                code={`powershell -ExecutionPolicy Bypass -File .\\install-kernyxa.ps1`}
                copiedId={copiedId}
                onCopy={handleCopy}
              />
            </div>
          )}

          {activeTab === 'macos' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    macOS 12+ (Apple Silicon & Intel)
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Génère une image disque <span className="font-mono">.dmg</span> universelle compatible Mac M1/M2/M3/M4 et Intel x86_64.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDownloadScript('macos')}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" />
                  Télécharger .sh
                </button>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0b0f14]/60 dark:text-slate-400">
                Prérequis : Xcode Command Line Tools (<span className="font-mono">xcode-select --install</span>), Node.js ≥ 20 et Rust (<span className="font-mono">rustup</span>).
              </div>

              <CommandBlock
                id="mac-univ"
                label="Compiler le paquet universel macOS (.dmg)"
                code={`npm install\nrustup target add aarch64-apple-darwin x86_64-apple-darwin\nnpx tauri build --target universal-apple-darwin --bundles dmg`}
                copiedId={copiedId}
                onCopy={handleCopy}
              />

              <CommandBlock
                id="mac-run"
                label="Lancer le script d’installation / build"
                code={`chmod +x install-kernyxa-macos.sh\n./install-kernyxa-macos.sh`}
                copiedId={copiedId}
                onCopy={handleCopy}
              />
            </div>
          )}

          {activeTab === 'linux' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Linux (Debian, Ubuntu, Fedora, Arch)
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Génère les paquets <span className="font-mono">.AppImage</span> et <span className="font-mono">.deb</span> configurés dans <span className="font-mono">src-tauri/tauri.conf.json</span>.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleDownloadScript('linux')}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" />
                  Télécharger .sh
                </button>
              </div>

              <CommandBlock
                id="linux-deps"
                label="Dépendances système (Debian / Ubuntu)"
                code={`sudo apt-get update && sudo apt-get install -y \\\n  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \\\n  librsvg2-dev libssl-dev pkg-config build-essential openssh-client`}
                copiedId={copiedId}
                onCopy={handleCopy}
              />

              <CommandBlock
                id="linux-build"
                label="Compiler les paquets .AppImage et .deb"
                code={`npm install\nnpx tauri build --bundles appimage,deb`}
                copiedId={copiedId}
                onCopy={handleCopy}
              />
            </div>
          )}

          {activeTab === 'mobile' && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  iOS, iPadOS & Android (PWA autonome)
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Installez Kernyxa directement sur l’écran d’accueil pour consulter vos référentiels et rapports hors connexion.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div
                  className={`rounded-md border p-4 space-y-2.5 text-xs ${
                    isIOS
                      ? 'border-blue-500/60 bg-blue-50/40 dark:border-blue-500/50 dark:bg-blue-950/20'
                      : 'border-slate-200 dark:border-slate-800'
                  }`}
                >
                  <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                    <Share className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                    iPhone / iPad (Safari)
                  </div>
                  <ol className="list-decimal space-y-1.5 pl-4 text-slate-600 dark:text-slate-400">
                    <li>Ouvrez cette page dans Safari.</li>
                    <li>
                      Touchez le bouton <strong>Partager</strong> dans la barre d’outils.
                    </li>
                    <li>
                      Sélectionnez <strong>Sur l’écran d’accueil</strong> puis <strong>Ajouter</strong>.
                    </li>
                  </ol>
                </div>

                <div className="rounded-md border border-slate-200 p-4 space-y-2.5 text-xs dark:border-slate-800">
                  <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                    <Download className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                    Android (Chrome / Edge)
                  </div>
                  {isPWAInstallable && !isPWAInstalled ? (
                    <div className="space-y-3">
                      <p className="text-slate-600 dark:text-slate-400">
                        Votre navigateur Android prend en charge l’installation directe en un appui.
                      </p>
                      <button
                        type="button"
                        disabled={installingPWA}
                        onClick={() => void handlePWAInstall()}
                        className="inline-flex w-full items-center justify-center gap-1.5 rounded-md bg-blue-600 px-3 py-2 text-xs font-medium text-white hover:bg-blue-700"
                      >
                        <Download className="h-3.5 w-3.5" />
                        {installingPWA ? 'Installation…' : 'Installer sur Android'}
                      </button>
                    </div>
                  ) : (
                    <ol className="list-decimal space-y-1.5 pl-4 text-slate-600 dark:text-slate-400">
                      <li>Ouvrez le menu <strong>⋮</strong> du navigateur.</li>
                      <li>
                        Touchez <strong>Installer l’application</strong> ou <strong>Ajouter à l’écran d’accueil</strong>.
                      </li>
                      <li>Confirmez pour créer le raccourci autonome.</li>
                    </ol>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between gap-3 border-t border-slate-200 bg-slate-50/70 px-5 py-3 text-[11px] text-slate-500 dark:border-slate-800 dark:bg-[#0b0f14]/60 dark:text-slate-400">
          <span>
            Identifiant paquet : <span className="font-mono text-slate-700 dark:text-slate-300">fr.kernyxa.desktop</span> · v0.1.0
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            Fermer
          </button>
        </div>
      </div>
    </div>
  );
};
