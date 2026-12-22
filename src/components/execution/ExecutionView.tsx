import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  KeyRound,
  Play,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import { OS_TARGET_MAP } from '../../data/catalog';
import type {
  AppSettings,
  ManagedHost,
  SecurityRule,
  SnapshotEntry,
} from '../../types';
import { computeSha256, shortHash } from '../../utils/crypto';

interface ExecutionViewProps {
  rules: SecurityRule[];
  hosts: ManagedHost[];
  snapshots: SnapshotEntry[];
  settings: AppSettings;
  preselectedRuleId: string | null;
  onRecordExecution: (payload: {
    host: ManagedHost;
    rule: SecurityRule;
    mode: 'dry_run' | 'apply' | 'rollback';
    stdout: string;
    snapshot?: SnapshotEntry;
  }) => Promise<void>;
  onRestoreSnapshot: (snapshotId: string) => Promise<void>;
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
  rules,
  hosts,
  snapshots,
  settings,
  preselectedRuleId,
  onRecordExecution,
  onRestoreSnapshot,
}) => {
  const [selectedHostId, setSelectedHostId] = useState(hosts[0]?.id ?? '');
  const [selectedRuleId, setSelectedRuleId] = useState(preselectedRuleId ?? rules[1]?.id ?? rules[0]?.id ?? '');
  const [dryRun, setDryRun] = useState(settings.enforceDryRun);
  const [elevateModalOpen, setElevateModalOpen] = useState(false);
  const [consoleLog, setConsoleLog] = useState<string[]>([
    'Prêt pour le pré-contrôle. Aucune commande n’est exécutée sans validation explicite.',
  ]);
  const [activeSnapshotId, setActiveSnapshotId] = useState(snapshots[0]?.id ?? '');

  const selectedHost = hosts.find((h) => h.id === selectedHostId) ?? hosts[0];
  const compatibleRules = useMemo(() => {
    if (!selectedHost) return rules;
    const filtered = rules.filter((r) => r.osTargets.includes(selectedHost.osTarget));
    return filtered.length > 0 ? filtered : rules;
  }, [rules, selectedHost]);

  const selectedRule =
    rules.find((r) => r.id === selectedRuleId) ?? compatibleRules[0] ?? rules[0];

  const activeSnapshot =
    snapshots.find((s) => s.id === activeSnapshotId) ?? snapshots[0];

  const diffLines = useMemo(
    () =>
      activeSnapshot
        ? computeSimpleDiff(activeSnapshot.beforeContent, activeSnapshot.afterContent)
        : [],
    [activeSnapshot],
  );

  const runSimulationOrApply = async (mode: 'dry_run' | 'apply' | 'rollback') => {
    if (!selectedHost || !selectedRule) return;
    const now = new Date().toLocaleTimeString('fr-FR');
    const lines: string[] = [
      `[${now}] Cible : ${selectedHost.name} (${selectedHost.connectionType.toUpperCase()} · ${OS_TARGET_MAP[selectedHost.osTarget]?.shortLabel})`,
      `[${now}] Contrôle : ${selectedRule.code} — ${selectedRule.title}`,
      `[${now}] Pré-contrôle : ${selectedRule.verifyCommand}`,
      `  -> État observé avant : ${selectedRule.lastObservedValue ?? 'non évalué'}`,
    ];

    let createdSnapshot: SnapshotEntry | undefined;

    if (mode === 'dry_run') {
      lines.push(`[${now}] [DRY-RUN] Simulation activée : aucune modification système effectuée.`);
      lines.push(`  -> Commande prévue : ${selectedRule.applyCommand}`);
      lines.push(`  -> Valeur cible attendue : ${selectedRule.expectedValue ?? 'conforme'}`);
    } else if (mode === 'apply') {
      const beforeContent = `# État avant ${selectedRule.code}\n${selectedRule.configPath ?? 'config'} = ${selectedRule.lastObservedValue ?? 'default'}`;
      const afterContent = `# État après ${selectedRule.code}\n${selectedRule.configPath ?? 'config'} = ${selectedRule.expectedValue ?? 'hardened'}`;
      const hash = await computeSha256(beforeContent + selectedRule.code + Date.now());
      createdSnapshot = {
        id: `snap-${Date.now().toString(36)}`,
        hostId: selectedHost.id,
        hostName: selectedHost.name,
        osTarget: selectedHost.osTarget,
        label: `Avant ${selectedRule.code}`,
        createdAt: new Date().toISOString(),
        filePath: selectedRule.configPath ?? 'paramètre système',
        sha256: hash,
        ruleIds: [selectedRule.id],
        beforeContent,
        afterContent,
      };
      lines.push(`[${now}] Snapshot local créé : SHA-256 ${shortHash(hash, 12)}`);
      lines.push(`[${now}] [EXEC] Application simulée (aperçu web sans accès root réel) : ${selectedRule.applyCommand}`);
      lines.push(`[${now}] Post-contrôle : OK (${selectedRule.expectedValue ?? 'conforme'})`);
      setActiveSnapshotId(createdSnapshot.id);
    } else {
      lines.push(`[${now}] [ROLLBACK] Restauration de l’état précédent : ${selectedRule.rollbackCommand}`);
      lines.push(`[${now}] Post-contrôle rollback : état restauré.`);
    }

    setConsoleLog(lines);
    await onRecordExecution({
      host: selectedHost,
      rule: selectedRule,
      mode,
      stdout: lines.join('\n'),
      snapshot: createdSnapshot,
    });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Exécution connectée & snapshots
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Pré-contrôle, simulation dry-run, élévation explicite et comparaison visuelle avant/après des sauvegardes locales.
        </p>
      </div>

      {/* Simulation notice for web preview */}
      <div className="flex items-start gap-3 rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-700 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-300">
        <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
        <div>
          Dans la version bureau native <strong>Tauri / Rust</strong>, les clés SSH et jetons WinRM sont lus exclusivement depuis le trousseau système OS (Keychain, Credential Manager, Secret Service). Dans cet aperçu navigateur, les exécutions sont simulées sans modifier votre machine.
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Target & execution control */}
        <section className="xl:col-span-6 space-y-4 rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720]">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Session contrôlée
          </h2>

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
                onChange={(e) => setSelectedRuleId(e.target.value)}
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
              <div className="flex items-center justify-between">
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

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={dryRun}
                onChange={(e) => setDryRun(e.target.checked)}
                className="accent-blue-600"
              />
              Mode dry-run obligatoire
            </label>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => runSimulationOrApply('rollback')}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Rollback
              </button>
              <button
                type="button"
                onClick={() => {
                  if (dryRun) {
                    void runSimulationOrApply('dry_run');
                  } else if (settings.requireElevationConfirm) {
                    setElevateModalOpen(true);
                  } else {
                    void runSimulationOrApply('apply');
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
              >
                <Play className="h-3.5 w-3.5" />
                {dryRun ? 'Lancer dry-run' : 'Appliquer (snapshot auto)'}
              </button>
            </div>
          </div>

          <pre className="min-h-[160px] overflow-x-auto rounded-md bg-[#0b0f14] p-4 font-mono text-[11px] leading-relaxed text-emerald-300/95">
            {consoleLog.join('\n')}
          </pre>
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

      {/* Explicit privilege elevation guardrail modal */}
      {elevateModalOpen && selectedRule && selectedHost && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-[#111720]">
            <div className="flex items-start gap-3">
              <ShieldAlert className="h-5 w-5 shrink-0 text-amber-500" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Confirmation d’élévation de privilèges
                </h3>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                  Vous êtes sur le point d’appliquer <strong>{selectedRule.code}</strong> sur{' '}
                  <strong>{selectedHost.name}</strong> avec création automatique d’un snapshot local.
                </p>
              </div>
            </div>
            <pre className="overflow-x-auto rounded bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
              <code>{selectedRule.applyCommand}</code>
            </pre>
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
                onClick={() => {
                  setElevateModalOpen(false);
                  void runSimulationOrApply('apply');
                }}
                className="rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700"
              >
                Confirmer et exécuter (simulation)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
