import React, { useState } from 'react';
import {
  CheckCircle2,
  Download,
  Lock,
  Moon,
  RotateCcw,
  ShieldCheck,
  Sun,
  Terminal,
  AlertTriangle,
} from 'lucide-react';
import type { AccessLockSettings, AppSettings, AuditResult } from '../../types';
import { createAccessLockHash, verifyAccessLockSecret } from '../../utils/accessLock';

interface SettingsViewProps {
  settings: AppSettings;
  onUpdateSettings: (next: AppSettings) => void;
  onResetSampleData: () => Promise<void>;
  onOpenInstallModal?: () => void;
  onLockNow?: () => void;
  onAuditSecurityEvent?: (
    action: string,
    result: AuditResult,
    detail?: string,
  ) => Promise<void>;
}

const TAURI_TREE = `kernyxa/
├── src/                         # Interface React + TypeScript + Tailwind CSS
│   ├── components/
│   │   ├── frameworks/          # Référentiels CIS/ANSSI/NIST, import JSON/YAML, OS
│   │   ├── dashboard/           # Synthèse scores multi-OS & alertes dérogations
│   │   ├── scripts/             # Générateur Bash / PowerShell / Ansible
│   │   ├── execution/           # Exécution contrôlée, snapshots & diff visuel
│   │   ├── audit/               # Journal SHA-256, dérogations & export rapports
│   │   └── settings/            # Ollama local, confidentialité & build Tauri
│   ├── data/                    # Catalogues OS, jeu d'exemple & modèles YAML/JSON
│   └── utils/                   # Moteur de conformité, parser YAML, WebCrypto
├── src-tauri/                   # Backend natif Rust (Tauri v2)
│   ├── Cargo.toml               # Dépendances : rusqlite, sha2, keyring, reqwest
│   ├── tauri.conf.json          # Packaging .msi/.exe, .dmg, .AppImage/.deb
│   └── src/
│       ├── main.rs              # Commandes IPC sécurisées & moindre privilège
│       ├── db.rs                # SQLite locale protégée (PRAGMA foreign_keys)
│       ├── executor.rs          # Exécution locale/SSH/WinRM + mode dry-run
│       ├── snapshot.rs          # Snapshots horodatés & empreintes SHA-256
│       ├── audit.rs             # Journal append-only chaîné SHA-256
│       └── ollama.rs            # Connecteur HTTP localhost (désactivé par défaut)
└── package.json`;

export const SettingsView: React.FC<SettingsViewProps> = ({
  settings,
  onUpdateSettings,
  onResetSampleData,
  onOpenInstallModal,
  onLockNow,
  onAuditSecurityEvent,
}) => {
  const [ollamaTestResult, setOllamaTestResult] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);
  const [testingOllama, setTestingOllama] = useState(false);
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);

  // Local access lock state
  const accessLock: AccessLockSettings | undefined = settings.accessLock;
  const lockEnabled = Boolean(accessLock?.enabled);
  const [currentSecret, setCurrentSecret] = useState('');
  const [newSecret, setNewSecret] = useState('');
  const [confirmSecret, setConfirmSecret] = useState('');
  const [lockBusy, setLockBusy] = useState(false);
  const [lockFeedback, setLockFeedback] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  const handleSavePassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    setLockFeedback(null);

    if (newSecret.length < 6) {
      setLockFeedback({
        ok: false,
        message: 'La phrase secrète doit contenir au moins 6 caractères.',
      });
      return;
    }
    if (newSecret !== confirmSecret) {
      setLockFeedback({
        ok: false,
        message: 'La confirmation ne correspond pas à la phrase secrète.',
      });
      return;
    }

    setLockBusy(true);
    try {
      if (lockEnabled && accessLock) {
        const valid = await verifyAccessLockSecret(currentSecret, accessLock);
        if (!valid) {
          setLockFeedback({
            ok: false,
            message: 'Phrase secrète actuelle incorrecte.',
          });
          await onAuditSecurityEvent?.(
            'Échec de vérification avant modification de la phrase secrète',
            'failed',
          );
          return;
        }
      }

      const derived = await createAccessLockHash(newSecret);
      const nextLock: AccessLockSettings = {
        enabled: true,
        passwordHash: derived.hash,
        salt: derived.salt,
        iterations: derived.iterations,
        autoLockMinutes: accessLock?.autoLockMinutes ?? 15,
        lockOnHidden: accessLock?.lockOnHidden ?? true,
        failedAttempts: 0,
        lockedUntil: undefined,
      };
      onUpdateSettings({ ...settings, accessLock: nextLock });
      setCurrentSecret('');
      setNewSecret('');
      setConfirmSecret('');
      setLockFeedback({
        ok: true,
        message: lockEnabled
          ? 'Phrase secrète mise à jour avec succès.'
          : 'Verrouillage local activé (PBKDF2-SHA256).',
      });
      await onAuditSecurityEvent?.(
        lockEnabled
          ? 'Modification de la phrase secrète de verrouillage local'
          : 'Activation du verrouillage local par phrase secrète',
        'config_change',
      );
    } finally {
      setLockBusy(false);
    }
  };

  const handleDisableLock = async () => {
    if (!accessLock?.enabled) return;
    setLockFeedback(null);
    if (!currentSecret) {
      setLockFeedback({
        ok: false,
        message: 'Saisissez la phrase secrète actuelle pour désactiver le verrouillage.',
      });
      return;
    }
    setLockBusy(true);
    try {
      const valid = await verifyAccessLockSecret(currentSecret, accessLock);
      if (!valid) {
        setLockFeedback({
          ok: false,
          message: 'Phrase secrète actuelle incorrecte.',
        });
        await onAuditSecurityEvent?.(
          'Échec de vérification lors de la tentative de désactivation du verrouillage',
          'failed',
        );
        return;
      }
      onUpdateSettings({
        ...settings,
        accessLock: {
          enabled: false,
          passwordHash: '',
          salt: '',
          iterations: accessLock.iterations,
          autoLockMinutes: accessLock.autoLockMinutes,
          lockOnHidden: accessLock.lockOnHidden,
          failedAttempts: 0,
          lockedUntil: undefined,
        },
      });
      setCurrentSecret('');
      setNewSecret('');
      setConfirmSecret('');
      setLockFeedback({
        ok: true,
        message: 'Verrouillage local désactivé.',
      });
      await onAuditSecurityEvent?.(
        'Désactivation du verrouillage local',
        'config_change',
      );
    } finally {
      setLockBusy(false);
    }
  };

  const handleTestOllama = async () => {
    setTestingOllama(true);
    setOllamaTestResult(null);
    try {
      const res = await fetch(`${settings.ollama.baseUrl.replace(/\/$/, '')}/api/tags`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as { models?: { name: string }[] };
      const count = data.models?.length ?? 0;
      setOllamaTestResult({
        ok: true,
        message: `Serveur Ollama local joignable (${count} modèle(s) détecté(s)).`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'échec de connexion';
      setOllamaTestResult({
        ok: false,
        message: `Serveur local non joignable sur ${settings.ollama.baseUrl} (${msg}).`,
      });
    } finally {
      setTestingOllama(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Paramètres locaux & architecture Tauri
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Stockage 100 % local, aucune télémétrie, connecteur Ollama hors ligne optionnel et guide de compilation multi-OS.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* General & Security preferences */}
        <section className="space-y-5 rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720]">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Préférences & garde-fous
          </h2>

          <div className="flex items-center justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
            <div>
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">Thème d’interface</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Thème sombre par défaut orienté outil technique.
              </div>
            </div>
            <div className="flex rounded-md bg-slate-100 p-1 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => onUpdateSettings({ ...settings, theme: 'dark' })}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium ${
                  settings.theme === 'dark'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                <Moon className="h-3.5 w-3.5" />
                Sombre
              </button>
              <button
                type="button"
                onClick={() => onUpdateSettings({ ...settings, theme: 'light' })}
                className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium ${
                  settings.theme === 'light'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                <Sun className="h-3.5 w-3.5" />
                Clair
              </button>
            </div>
          </div>

          <label className="block space-y-1 text-xs">
            <span className="font-medium text-slate-900 dark:text-slate-100">Identifiant opérateur local</span>
            <input
              type="text"
              value={settings.operatorName}
              onChange={(e) => onUpdateSettings({ ...settings, operatorName: e.target.value })}
              className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </label>

          <div className="space-y-2.5 text-xs text-slate-700 dark:text-slate-300">
            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.enforceDryRun}
                onChange={(e) => onUpdateSettings({ ...settings, enforceDryRun: e.target.checked })}
                className="accent-blue-600"
              />
              Démarrer les sessions en mode simulation (dry-run) plutôt qu’en application réelle
            </label>
            <label className="flex items-center gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.requireElevationConfirm}
                onChange={(e) =>
                  onUpdateSettings({ ...settings, requireElevationConfirm: e.target.checked })
                }
                className="accent-blue-600"
              />
              Exiger la saisie du code de la règle avant toute application réelle ou rollback
            </label>
          </div>

          <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                  Réinitialiser le jeu de données d’exemple
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Restaure les référentiels CIS, ANSSI, NIST et DISA STIG d’origine.
                </div>
              </div>
              <button
                type="button"
                onClick={() => setConfirmResetOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-red-200 px-3.5 py-2 text-xs font-medium text-red-600 hover:bg-red-500/10 dark:border-red-900/60 dark:text-red-400 whitespace-nowrap"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Réinitialiser
              </button>
            </div>
          </div>
        </section>

        {/* Optional local Ollama connector */}
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                IA locale optionnelle (Ollama hors ligne)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Désactivée par défaut. Aucune donnée n’est transmise vers un service cloud externe.
              </p>
            </div>
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-800 dark:text-slate-200 cursor-pointer whitespace-nowrap">
              <input
                type="checkbox"
                checked={settings.ollama.enabled}
                onChange={(e) =>
                  onUpdateSettings({
                    ...settings,
                    ollama: { ...settings.ollama, enabled: e.target.checked },
                  })
                }
                className="accent-blue-600"
              />
              {settings.ollama.enabled ? 'Activé' : 'Désactivé'}
            </label>
          </div>

          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-slate-600 dark:text-slate-400">URL locale Ollama</span>
              <input
                type="url"
                value={settings.ollama.baseUrl}
                onChange={(e) =>
                  onUpdateSettings({
                    ...settings,
                    ollama: { ...settings.ollama, baseUrl: e.target.value },
                  })
                }
                className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block space-y-1">
                <span className="text-slate-600 dark:text-slate-400">Modèle local</span>
                <input
                  type="text"
                  value={settings.ollama.model}
                  onChange={(e) =>
                    onUpdateSettings({
                      ...settings,
                      ollama: { ...settings.ollama, model: e.target.value },
                    })
                  }
                  className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-slate-600 dark:text-slate-400">Délai maximal (secondes)</span>
                <input
                  type="number"
                  min={5}
                  max={120}
                  value={settings.ollama.timeoutSec}
                  onChange={(e) =>
                    onUpdateSettings({
                      ...settings,
                      ollama: {
                        ...settings.ollama,
                        timeoutSec: Number(e.target.value) || 30,
                      },
                    })
                  }
                  className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </label>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              disabled={testingOllama}
              onClick={() => void handleTestOllama()}
              className="rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {testingOllama ? 'Test en cours…' : 'Tester la connexion locale'}
            </button>
            {ollamaTestResult && (
              <span
                className={`inline-flex items-center gap-1.5 text-xs ${
                  ollamaTestResult.ok
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                {ollamaTestResult.ok ? (
                  <CheckCircle2 className="h-3.5 w-3.5" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5" />
                )}
                {ollamaTestResult.message}
              </span>
            )}
          </div>
        </section>
      </div>

      {/* Local Access Security & Lock */}
      <section className="space-y-5 rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-2.5">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Sécurité d’accès locale
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Protégez l’interface locale par phrase secrète hachée (PBKDF2-SHA256, 150 000 itérations, sel aléatoire). Aucun mot de passe n’est stocké en clair.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <span
              className={`rounded-md border px-2.5 py-1 text-[11px] font-medium ${
                lockEnabled
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-slate-200 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300'
              }`}
            >
              {lockEnabled ? 'Verrouillage actif' : 'Non configuré'}
            </span>
            {lockEnabled && onLockNow && (
              <button
                type="button"
                onClick={onLockNow}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                Verrouiller maintenant
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <form onSubmit={(e) => void handleSavePassphrase(e)} className="space-y-3 text-xs">
            {lockEnabled && (
              <label className="block space-y-1">
                <span className="text-slate-600 dark:text-slate-400">
                  Phrase secrète actuelle
                </span>
                <input
                  type="password"
                  autoComplete="current-password"
                  spellCheck={false}
                  value={currentSecret}
                  onChange={(e) => setCurrentSecret(e.target.value)}
                  className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </label>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block space-y-1">
                <span className="text-slate-600 dark:text-slate-400">
                  {lockEnabled ? 'Nouvelle phrase secrète' : 'Phrase secrète (6+ car.)'}
                </span>
                <input
                  type="password"
                  autoComplete="new-password"
                  spellCheck={false}
                  minLength={6}
                  value={newSecret}
                  onChange={(e) => setNewSecret(e.target.value)}
                  className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-slate-600 dark:text-slate-400">Confirmer</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  spellCheck={false}
                  value={confirmSecret}
                  onChange={(e) => setConfirmSecret(e.target.value)}
                  className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </label>
            </div>

            {lockFeedback && (
              <div
                role={lockFeedback.ok ? 'status' : 'alert'}
                aria-live="polite"
                className={`inline-flex items-center gap-1.5 text-xs ${
                  lockFeedback.ok
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-600 dark:text-red-400'
                }`}
              >
                {lockFeedback.ok ? (
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                )}
                {lockFeedback.message}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="submit"
                disabled={lockBusy}
                className="rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
              >
                {lockEnabled ? 'Mettre à jour la phrase' : 'Activer le verrouillage'}
              </button>
              {lockEnabled && (
                <button
                  type="button"
                  disabled={lockBusy}
                  onClick={() => void handleDisableLock()}
                  className="rounded-md border border-red-200 px-3.5 py-2 text-xs font-medium text-red-600 hover:bg-red-500/10 disabled:opacity-50 dark:border-red-900/60 dark:text-red-400 whitespace-nowrap"
                >
                  Désactiver
                </button>
              )}
            </div>
          </form>

          <div className="space-y-4 border-t border-slate-200 pt-4 text-xs lg:border-l lg:border-t-0 lg:pl-6 lg:pt-0 dark:border-slate-800">
            <label className="block space-y-1">
              <span className="font-medium text-slate-900 dark:text-slate-100">
                Verrouillage automatique après inactivité
              </span>
              <select
                value={accessLock?.autoLockMinutes ?? 15}
                onChange={(e) => {
                  const minutes = Number(e.target.value);
                  onUpdateSettings({
                    ...settings,
                    accessLock: {
                      enabled: accessLock?.enabled ?? false,
                      passwordHash: accessLock?.passwordHash ?? '',
                      salt: accessLock?.salt ?? '',
                      iterations: accessLock?.iterations ?? 150000,
                      autoLockMinutes: minutes,
                      lockOnHidden: accessLock?.lockOnHidden ?? true,
                      failedAttempts: accessLock?.failedAttempts ?? 0,
                      lockedUntil: accessLock?.lockedUntil,
                    },
                  });
                }}
                className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value={0}>Désactivé</option>
                <option value={5}>5 minutes</option>
                <option value={15}>15 minutes</option>
                <option value={30}>30 minutes</option>
              </select>
            </label>

            <label className="flex items-start gap-2.5 text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={accessLock?.lockOnHidden ?? true}
                onChange={(e) =>
                  onUpdateSettings({
                    ...settings,
                    accessLock: {
                      enabled: accessLock?.enabled ?? false,
                      passwordHash: accessLock?.passwordHash ?? '',
                      salt: accessLock?.salt ?? '',
                      iterations: accessLock?.iterations ?? 150000,
                      autoLockMinutes: accessLock?.autoLockMinutes ?? 15,
                      lockOnHidden: e.target.checked,
                      failedAttempts: accessLock?.failedAttempts ?? 0,
                      lockedUntil: accessLock?.lockedUntil,
                    },
                  })
                }
                className="mt-0.5 accent-blue-600"
              />
              <span>
                Verrouiller immédiatement lorsque l’onglet ou la fenêtre est masquée
              </span>
            </label>

            <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
              Temporisation anti-force brute automatique : 30 s après 5 échecs consécutifs, puis 120 s après 8 échecs. Chaque verrouillage, déverrouillage et échec est journalisé dans la chaîne SHA-256.
            </p>
          </div>
        </div>
      </section>

      {/* Tauri v2 Architecture & Build instructions */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <Terminal className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Arborescence & compilation native Tauri v2 (Rust)
          </div>
          {onOpenInstallModal && (
            <button
              type="button"
              onClick={onOpenInstallModal}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Installation multi-plateformes
            </button>
          )}
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Les fichiers backend Rust complets (<span className="font-mono">src-tauri/</span> : commandes IPC, SQLite chiffrable, exécution contrôlée, snapshots SHA-256, journal append-only et client Ollama localhost) sont inclus dans le dépôt pour générer les paquets installables multi-OS.
        </p>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <pre className="overflow-x-auto rounded-md bg-[#0b0f14] p-4 font-mono text-[11px] leading-relaxed text-slate-200">
            <code>{TAURI_TREE}</code>
          </pre>
          <pre className="overflow-x-auto rounded-md bg-[#0b0f14] p-4 font-mono text-[11px] leading-relaxed text-slate-200">
            <code>{`# Prérequis : Rust (rustup), Node.js >= 20, dépendances système Tauri v2
npm install

# Développement bureau natif
npx tauri dev

# Packaging installable multi-OS
# Windows (.msi / .exe)
npx tauri build --target x86_64-pc-windows-msvc

# macOS (.dmg universel)
npx tauri build --target universal-apple-darwin

# Linux (.AppImage / .deb)
npx tauri build --bundles appimage,deb`}</code>
          </pre>
        </div>
      </section>

      {/* Confirm reset modal */}
      {confirmResetOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-[#111720]">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Réinitialiser toutes les données locales ?
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Les référentiels importés, modifications de statuts et entrées ajoutées au journal local seront remplacés par le jeu d’exemple initial.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmResetOpen(false)}
                className="rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Annuler
              </button>
              <button
                type="button"
                onClick={() => {
                  setConfirmResetOpen(false);
                  void onResetSampleData();
                }}
                className="rounded-md bg-red-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-red-700"
              >
                Confirmer la réinitialisation
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
