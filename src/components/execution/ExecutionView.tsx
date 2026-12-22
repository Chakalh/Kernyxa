import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  KeyRound,
  Play,
  RotateCcw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { OS_TARGET_MAP } from '../../data/catalog';
import type {
  AppSettings,
  ManagedHost,
  SecurityFramework,
  SecurityRule,
  SnapshotEntry,
} from '../../types';
import { computeSha256, shortHash } from '../../utils/crypto';
import { triggerFileDownload } from '../../utils/parser';
import {
  executeRemediation,
  getPreferredScriptFormat,
  isNativeExecutorAvailable,
} from '../../utils/remediationEngine';
import { generateHardeningScript } from '../../utils/scriptGenerator';

export interface ExecutionRecordPayload {
  host: ManagedHost;
  rule: SecurityRule;
  mode: 'dry_run' | 'apply' | 'rollback' | 'package_export' | 'confirm_applied';
  stdout: string;
  stderr?: string;
  exitCode?: number;
  executedLive?: boolean;
  snapshot?: SnapshotEntry;
}

interface ExecutionViewProps {
  frameworks: SecurityFramework[];
  rules: SecurityRule[];
  hosts: ManagedHost[];
  snapshots: SnapshotEntry[];
  settings: AppSettings;
  preselectedRuleId: string | null;
  onRecordExecution: (payload: ExecutionRecordPayload) => Promise<void>;
  onRestoreSnapshot: (snapshotId: string) => Promise<void>;
  onOpenInstallModal: () => void;
}

interface LineDiff {
  type: 'same' | 'removed' | 'added';
  text: string;
}

function computeSimpleDiff(before: string, after: string): LineDiff[] {
  const bLines = before.split('\n');
  const aLines = after.split('\n');
  const max = Math.max(bLines.length, aLines.length);
  const diff: LineDiff[] = [];
  for (let i = 0; i < max; i++) {
    const b = bLines[i];
    const a = aLines[i];
    if (b === a) {
      if (b !== undefined) diff.push({ type: 'same', text: b });
    } else {
      if (b !== undefined) diff.push({ type: 'removed', text: b });
      if (a !== undefined) diff.push({ type: 'added', text: a });
    }
  }
  return diff;
}

export const ExecutionView: React.FC<ExecutionViewProps> = ({
  frameworks,
  rules,
  hosts,
  snapshots,
  settings,
  preselectedRuleId,
  onRecordExecution,
  onRestoreSnapshot,
  onOpenInstallModal,
}) => {
  const nativeAvailable = useMemo(() => isNativeExecutorAvailable(), []);
  const [selectedHostId, setSelectedHostId] = useState(hosts[0]?.id ?? '');
  const [selectedRuleId, setSelectedRuleId] = useState(
    preselectedRuleId ?? rules[1]?.id ?? rules[0]?.id ?? '',
  );
  const [executionMode, setExecutionMode] = useState<'dry_run' | 'real'>(
    settings.enforceDryRun ? 'dry_run' : 'real',
  );
  const [elevateModalOpen, setElevateModalOpen] = useState(false);
  const [pendingAction, setPendingAction] = useState<'apply' | 'rollback'>('apply');
  const [ackRisk, setAckRisk] = useState(false);
  const [confirmCodeInput, setConfirmCodeInput] = useState('');
  const [running, setRunning] = useState(false);
  const [consoleLog, setConsoleLog] = useState<string[]>([
    'Prêt pour le pré-contrôle. Aucune commande n’est exécutée sans validation explicite.',
  ]);
  const [consoleError, setConsoleError] = useState<string>('');
  const [exportedRuleId, setExportedRuleId] = useState<string | null>(null);
  const [activeSnapshotId, setActiveSnapshotId] = useState(snapshots[0]?.id ?? '');

  useEffect(() => {
    if (preselectedRuleId) {
      setSelectedRuleId(preselectedRuleId);
      const matchingHost = hosts.find((h) => {
        const r = rules.find((item) => item.id === preselectedRuleId);
        return r ? r.osTargets.includes(h.osTarget) : false;
      });
      if (matchingHost) setSelectedHostId(matchingHost.id);
    }
  }, [preselectedRuleId, hosts, rules]);

  const selectedHost = hosts.find((h) => h.id === selectedHostId) ?? hosts[0];
  const compatibleRules = useMemo(() => {
    if (!selectedHost) return rules;
    const filtered = rules.filter((r) => r.osTargets.includes(selectedHost.osTarget));
    return filtered.length > 0 ? filtered : rules;
  }, [rules, selectedHost]);

  const selectedRule =
    rules.find((r) => r.id === selectedRuleId) ?? compatibleRules[0] ?? rules[0];

  const preferredScript = useMemo(
    () => (selectedHost ? getPreferredScriptFormat(selectedHost.osTarget) : null),
    [selectedHost],
  );

  const activeSnapshot =
    snapshots.find((s) => s.id === activeSnapshotId) ?? snapshots[0];

  const diffLines = useMemo(
    () =>
      activeSnapshot
        ? computeSimpleDiff(activeSnapshot.beforeContent, activeSnapshot.afterContent)
        : [],
    [activeSnapshot],
  );

  const openConfirmModal = (action: 'apply' | 'rollback') => {
    setPendingAction(action);
    setAckRisk(false);
    setConfirmCodeInput('');
    setElevateModalOpen(true);
  };

  const downloadExecutablePackage = async (
    host: ManagedHost,
    rule: SecurityRule,
    mode: 'apply' | 'rollback',
  ) => {
    const spec = getPreferredScriptFormat(host.osTarget);
    const scriptContent =
      mode === 'rollback'
        ? `# Rollback Kernyxa — ${rule.code} (${rule.title})\n# Cible : ${host.name} (${OS_TARGET_MAP[host.osTarget]?.shortLabel})\n\n${rule.rollbackCommand}\n`
        : generateHardeningScript([rule], {
            format: spec.format,
            dryRun: false,
            includeVerify: true,
            includeRollback: true,
          });
    const fileName = `kernyxa-${mode}-${rule.code.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.${spec.extension}`;
    triggerFileDownload(scriptContent, fileName, spec.mimeType);
    return fileName;
  };

  const executeSelected = async (
    mode: 'dry_run' | 'apply' | 'rollback',
    confirmationCode?: string,
  ) => {
    if (!selectedHost || !selectedRule) return;
    setRunning(true);
    setConsoleError('');
    const now = new Date().toLocaleTimeString('fr-FR');
    const fwCode =
      frameworks.find((f) => f.id === selectedRule.frameworkId)?.code ?? 'CUSTOM';

    try {
      const outcome = await executeRemediation({
        actor: settings.operatorName,
        host: selectedHost,
        rule: selectedRule,
        frameworkCode: fwCode,
        mode,
        userConfirmedElevation: mode !== 'dry_run',
        confirmationCode,
      });

      const lines: string[] = [
        `[${now}] Cible : ${selectedHost.name} (${selectedHost.connectionType.toUpperCase()} · ${OS_TARGET_MAP[selectedHost.osTarget]?.shortLabel})`,
        `[${now}] Contrôle : ${selectedRule.code} — ${selectedRule.title}`,
        `[${now}] Mode : ${
          mode === 'dry_run'
            ? 'SIMULATION (dry-run)'
            : outcome.executedLive
              ? 'APPLICATION RÉELLE (Tauri Rust natif)'
              : 'APPLICATION RÉELLE (paquet exécutable)'
        }`,
      ];

      let createdSnapshot: SnapshotEntry | undefined;

      if (mode !== 'dry_run') {
        const beforeContent = `# État avant ${selectedRule.code}\n${selectedRule.configPath ?? 'config'} = ${outcome.beforeState}`;
        const afterContent =
          mode === 'rollback'
            ? `# Rollback ${selectedRule.code}\n${selectedRule.configPath ?? 'config'} = ${outcome.afterState}`
            : `# État après ${selectedRule.code}\n${selectedRule.configPath ?? 'config'} = ${outcome.afterState}`;
        const hash = await computeSha256(beforeContent + selectedRule.code + Date.now());
        createdSnapshot = {
          id: `snap-${Date.now().toString(36)}`,
          hostId: selectedHost.id,
          hostName: selectedHost.name,
          osTarget: selectedHost.osTarget,
          label:
            mode === 'rollback'
              ? `Rollback ${selectedRule.code}`
              : `Avant ${selectedRule.code}`,
          createdAt: new Date().toISOString(),
          filePath: selectedRule.configPath ?? 'paramètre système',
          sha256: hash,
          ruleIds: [selectedRule.id],
          beforeContent,
          afterContent,
        };
        setActiveSnapshotId(createdSnapshot.id);
        lines.push(`[${now}] Snapshot local archivé : SHA-256 ${shortHash(hash, 12)}`);
      }

      if (mode !== 'dry_run' && !outcome.executedLive && !nativeAvailable) {
        const fileName = await downloadExecutablePackage(selectedHost, selectedRule, mode);
        lines.push(`[${now}] Script réel téléchargé : ${fileName}`);
        lines.push(`[${now}] Exécutez ce fichier avec privilèges administrateur sur la cible, puis confirmez le résultat ci-dessous.`);
        setExportedRuleId(selectedRule.id);
        setConsoleLog(lines);
        await onRecordExecution({
          host: selectedHost,
          rule: selectedRule,
          mode: 'package_export',
          stdout: lines.join('\n'),
          exitCode: 0,
          executedLive: false,
          snapshot: createdSnapshot,
        });
        return;
      }

      lines.push(`[${now}] Code retour : ${outcome.exitCode}`);
      if (outcome.stdout.trim()) lines.push(outcome.stdout.trim());
      if (outcome.stderr.trim()) setConsoleError(outcome.stderr.trim());

      setExportedRuleId(null);
      setConsoleLog(lines);
      await onRecordExecution({
        host: selectedHost,
        rule: selectedRule,
        mode,
        stdout: lines.join('\n'),
        stderr: outcome.stderr,
        exitCode: outcome.exitCode,
        executedLive: outcome.executedLive,
        snapshot: createdSnapshot,
      });
    } finally {
      setRunning(false);
    }
  };

  const handleConfirmAppliedExternally = async () => {
    if (!selectedHost || !selectedRule) return;
    const now = new Date().toLocaleTimeString('fr-FR');
    const stdout = `[${now}] Application réelle confirmée manuellement par ${settings.operatorName} après exécution du script sur ${selectedHost.name}.`;
    setConsoleLog((prev) => [...prev, stdout]);
    setExportedRuleId(null);
    await onRecordExecution({
      host: selectedHost,
      rule: selectedRule,
      mode: 'confirm_applied',
      stdout,
      exitCode: 0,
      executedLive: true,
    });
  };

  const isConfirmValid =
    selectedRule &&
    ackRisk &&
    (!settings.requireElevationConfirm ||
      confirmCodeInput.trim() === selectedRule.code.trim());

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Exécution connectée & application réelle
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Basculez entre simulation (dry-run) et application réelle des correctifs avec confirmation explicite, snapshot SHA-256 et journalisation.
        </p>
      </div>

      {/* Honest runtime mode notice */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-700 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-300">
        <div className="flex items-start gap-3">
          <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
          <div>
            {nativeAvailable ? (
              <>
                <strong>Agent natif Tauri v2 / Rust détecté :</strong> les correctifs locaux et ADB peuvent être appliqués directement avec pré/post-contrôle et snapshot SQLite.
              </>
            ) : (
              <>
                <strong>Mode navigateur / PWA :</strong> par sécurité navigateur, l’application réelle génère et télécharge un <strong>paquet exécutable réel</strong> ({preferredScript?.label ?? '.sh / .ps1'}) prêt à lancer sur la cible. Pour exécuter directement depuis l’interface, installez la version bureau native <strong>Tauri v2</strong>.
              </>
            )}
          </div>
        </div>
        {!nativeAvailable && (
          <button
            type="button"
            onClick={onOpenInstallModal}
            className="rounded-md border border-slate-200 px-3 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Installer Tauri v2
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Target & execution control */}
        <section className="xl:col-span-6 space-y-4 rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Session contrôlée
            </h2>

            {/* Dry-run vs Real segmented switch */}
            <div className="inline-flex rounded-md bg-slate-100 p-1 text-xs dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setExecutionMode('dry_run')}
                className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                  executionMode === 'dry_run'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Simulation
              </button>
              <button
                type="button"
                onClick={() => setExecutionMode('real')}
                className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                  executionMode === 'real'
                    ? 'bg-red-600 text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                Application réelle
              </button>
            </div>
          </div>

          {executionMode === 'real' && (
            <div className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50/70 px-3 py-2 text-[11px] text-red-800 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-300">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                Mode réel actif : chaque correctif modifie la configuration cible (ou génère le script exécutable réel hors dry-run). Une confirmation par saisie du code de règle est exigée.
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 text-xs">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Cible locale / distante</span>
              <select
                value={selectedHostId}
                onChange={(e) => setSelectedHostId(e.target.value)}
                className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              >
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name} ({h.connectionType.toUpperCase()} · {OS_TARGET_MAP[h.osTarget]?.shortLabel})
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Contrôle à traiter</span>
              <select
                value={selectedRule?.id ?? ''}
                onChange={(e) => {
                  setSelectedRuleId(e.target.value);
                  setExportedRuleId(null);
                }}
                className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              >
                {compatibleRules.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.code} — {r.title}
                  </option>
                ))}
              </select>
            </label>
          </div>

          {selectedHost?.keyringAlias && (
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Identifiant trousseau : {selectedHost.keyringAlias}
            </div>
          )}

          {selectedRule && (
            <div className="space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-900/50">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                  {selectedRule.code}
                </span>
                {selectedRule.destructive && (
                  <span className="inline-flex items-center gap-1 font-medium text-amber-600 dark:text-amber-400">
                    <AlertTriangle className="h-3.5 w-3.5" />
                    Commande sensible
                  </span>
                )}
              </div>
              <div className="text-slate-600 dark:text-slate-400">{selectedRule.potentialImpact}</div>
              <pre className="overflow-x-auto rounded bg-slate-950 p-2.5 font-mono text-[11px] text-slate-100">
                <code>{selectedRule.applyCommand}</code>
              </pre>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={running}
              onClick={() => {
                if (executionMode === 'real') {
                  openConfirmModal('rollback');
                } else {
                  void executeSelected('rollback');
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Rollback
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => {
                if (executionMode === 'dry_run') {
                  void executeSelected('dry_run');
                } else {
                  openConfirmModal('apply');
                }
              }}
              className={`inline-flex items-center gap-1.5 rounded-md px-4 py-2 text-xs font-medium text-white disabled:opacity-60 whitespace-nowrap ${
                executionMode === 'real'
                  ? 'bg-red-600 hover:bg-red-700'
                  : 'bg-blue-600 hover:bg-blue-700'
              }`}
            >
              {executionMode === 'dry_run' ? (
                <>
                  <Play className="h-3.5 w-3.5" />
                  {running ? 'Simulation…' : 'Lancer dry-run'}
                </>
              ) : nativeAvailable ? (
                <>
                  <Terminal className="h-3.5 w-3.5" />
                  {running ? 'Application…' : 'Appliquer en réel'}
                </>
              ) : (
                <>
                  <Download className="h-3.5 w-3.5" />
                  {running ? 'Préparation…' : 'Appliquer (export script réel)'}
                </>
              )}
            </button>
          </div>

          <pre className="min-h-[150px] overflow-x-auto rounded-md bg-[#0b0f14] p-4 font-mono text-[11px] leading-relaxed text-emerald-300/95">
            {consoleLog.join('\n')}
            {consoleError ? `\n[STDERR] ${consoleError}` : ''}
          </pre>

          {exportedRuleId && selectedRule?.id === exportedRuleId && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
              <span>Script réel téléchargé. Après exécution sur la cible :</span>
              <button
                type="button"
                onClick={() => void handleConfirmAppliedExternally()}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 whitespace-nowrap"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                Confirmer appliqué
              </button>
            </div>
          )}
        </section>

        {/* Snapshots & Visual Diff */}
        <section className="xl:col-span-6 space-y-4 rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Snapshots locaux & diff avant/après
            </h2>
            <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
              {snapshots.length} archive(s)
            </span>
          </div>

          <div className="space-y-2 max-h-44 overflow-y-auto">
            {snapshots.map((snap) => {
              const active = snap.id === activeSnapshot?.id;
              return (
                <button
                  key={snap.id}
                  type="button"
                  onClick={() => setActiveSnapshotId(snap.id)}
                  className={`flex w-full items-center justify-between gap-3 rounded-md border px-3 py-2 text-left text-xs transition-colors ${
                    active
                      ? 'border-blue-600 bg-blue-600/[0.07] dark:border-blue-500 dark:bg-blue-500/10'
                      : 'border-slate-200 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-slate-900 dark:text-slate-100">
                      {snap.label}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {snap.hostName} · <span className="font-mono">{snap.filePath}</span>
                    </div>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {shortHash(snap.sha256, 8)}
                  </span>
                </button>
              );
            })}
          </div>

          {activeSnapshot && (
            <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  SHA-256 : {shortHash(activeSnapshot.sha256, 14)}
                </div>
                <button
                  type="button"
                  onClick={() => void onRestoreSnapshot(activeSnapshot.id)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Restaurer ce snapshot
                </button>
              </div>

              {activeSnapshot.restoredAt && (
                <div className="text-xs text-emerald-700 dark:text-emerald-400">
                  Restauré le {new Date(activeSnapshot.restoredAt).toLocaleString('fr-FR')}
                </div>
              )}

              <div className="overflow-hidden rounded-md border border-slate-200 bg-[#0b0f14] font-mono text-[11px] leading-relaxed dark:border-slate-800">
                {diffLines.map((line, i) => (
                  <div
                    key={i}
                    className={`px-3 py-0.5 whitespace-pre-wrap ${
                      line.type === 'removed'
                        ? 'bg-red-500/15 text-red-300'
                        : line.type === 'added'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'text-slate-300'
                    }`}
                  >
                    <span className="mr-2 select-none text-slate-500">
                      {line.type === 'removed' ? '-' : line.type === 'added' ? '+' : ' '}
                    </span>
                    {line.text}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Explicit real-mode elevation confirmation guardrail modal */}
      {elevateModalOpen && selectedRule && selectedHost && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-[#111720]">
            <div className="flex items-start gap-3">
              <ShieldAlert className="h-5 w-5 shrink-0 text-red-500" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {pendingAction === 'rollback'
                    ? 'Confirmation de rollback réel'
                    : 'Confirmation d’application réelle'}
                </h3>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  Cible : <strong>{selectedHost.name}</strong> ({OS_TARGET_MAP[selectedHost.osTarget]?.shortLabel}).{' '}
                  {nativeAvailable
                    ? 'La commande sera exécutée via le backend natif Rust après création du snapshot local.'
                    : 'Un script exécutable réel (hors dry-run) sera généré et téléchargé pour exécution sur la cible.'}
                </p>
              </div>
            </div>

            <pre className="overflow-x-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
              <code>
                {pendingAction === 'rollback'
                  ? selectedRule.rollbackCommand
                  : selectedRule.applyCommand}
              </code>
            </pre>

            <label className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={ackRisk}
                onChange={(e) => setAckRisk(e.target.checked)}
                className="mt-0.5 accent-red-600"
              />
              <span>
                J’ai vérifié l’impact potentiel et je dispose d’un accès de secours / sauvegarde avant modification.
              </span>
            </label>

            {settings.requireElevationConfirm && (
              <label className="block space-y-1 text-xs">
                <span className="text-slate-600 dark:text-slate-400">
                  Saisir <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{selectedRule.code}</span> pour confirmer
                </span>
                <input
                  type="text"
                  value={confirmCodeInput}
                  onChange={(e) => setConfirmCodeInput(e.target.value)}
                  placeholder={selectedRule.code}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
              </label>
            )}

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setElevateModalOpen(false)}
                className="rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Annuler
              </button>
              <button
                type="button"
                disabled={!isConfirmValid}
                onClick={() => {
                  setElevateModalOpen(false);
                  void executeSelected(pendingAction, confirmCodeInput.trim());
                }}
                className="rounded-md bg-red-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {nativeAvailable
                  ? pendingAction === 'rollback'
                    ? 'Exécuter rollback réel'
                    : 'Exécuter en réel'
                  : 'Générer script réel'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
