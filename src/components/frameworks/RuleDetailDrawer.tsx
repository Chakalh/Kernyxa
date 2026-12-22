import React, { useState } from 'react';
import {
  Check,
  Copy,
  Play,
  Sparkles,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import { CRITICALITY_META, OS_TARGETS, STATUS_META } from '../../data/catalog';
import type {
  ComplianceStatus,
  OllamaSettings,
  OsTargetId,
  SecurityFramework,
  SecurityRule,
  WaiverInfo,
} from '../../types';
import { getWaiverState } from '../../utils/compliance';

interface RuleDetailDrawerProps {
  rule: SecurityRule | null;
  framework?: SecurityFramework;
  inScriptQueue: boolean;
  ollamaSettings: OllamaSettings;
  onClose: () => void;
  onToggleOsTarget: (ruleId: string, osId: OsTargetId) => void;
  onUpdateStatus: (ruleId: string, status: ComplianceStatus, waiver?: WaiverInfo) => void;
  onToggleScriptQueue: (ruleId: string) => void;
  onOpenExecution: (ruleId: string) => void;
  onDeleteRule: (ruleId: string) => void;
}

export const RuleDetailDrawer: React.FC<RuleDetailDrawerProps> = ({
  rule,
  framework,
  inScriptQueue,
  ollamaSettings,
  onClose,
  onToggleOsTarget,
  onUpdateStatus,
  onToggleScriptQueue,
  onOpenExecution,
  onDeleteRule,
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showWaiverForm, setShowWaiverForm] = useState(false);
  const [waiverReason, setWaiverReason] = useState('');
  const [waiverExpiry, setWaiverExpiry] = useState('2027-03-31');
  const [waiverApprover, setWaiverApprover] = useState('opérateur.local');
  const [waiverCompensating, setWaiverCompensating] = useState('');
  const [ollamaOutput, setOllamaOutput] = useState<string | null>(null);
  const [ollamaLoading, setOllamaLoading] = useState(false);

  if (!rule) return null;

  const copyCommand = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const waiverState = getWaiverState(rule.waiver?.expiresAt);

  const handleStatusClick = (status: ComplianceStatus) => {
    if (status === 'waived') {
      setWaiverReason(rule.waiver?.reason ?? '');
      setWaiverExpiry(rule.waiver?.expiresAt ?? '2027-03-31');
      setWaiverApprover(rule.waiver?.approvedBy ?? 'opérateur.local');
      setWaiverCompensating(rule.waiver?.compensatingControl ?? '');
      setShowWaiverForm(true);
    } else {
      setShowWaiverForm(false);
      onUpdateStatus(rule.id, status);
    }
  };

  const handleSaveWaiver = (e: React.FormEvent) => {
    e.preventDefault();
    if (!waiverReason.trim() || !waiverExpiry) return;
    onUpdateStatus(rule.id, 'waived', {
      reason: waiverReason.trim(),
      approvedBy: waiverApprover.trim() || 'opérateur.local',
      createdAt: new Date().toISOString().slice(0, 10),
      expiresAt: waiverExpiry,
      compensatingControl: waiverCompensating.trim() || undefined,
    });
    setShowWaiverForm(false);
  };

  const handleAskOllama = async () => {
    if (!ollamaSettings.enabled) {
      setOllamaOutput(
        'Le connecteur local Ollama est désactivé par défaut (aucune donnée transmise). Activez-le dans Paramètres pour interroger un serveur local http://127.0.0.1:11434.',
      );
      return;
    }
    setOllamaLoading(true);
    setOllamaOutput(null);
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), ollamaSettings.timeoutSec * 1000);
      const res = await fetch(`${ollamaSettings.baseUrl.replace(/\/$/, '')}/api/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model: ollamaSettings.model,
          stream: false,
          prompt: `Explique en français de façon concise et technique la règle de hardening ${rule.code} (${rule.title}) : risque, impact et vérification. Commande: ${rule.applyCommand}`,
        }),
      });
      clearTimeout(timeout);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as { response?: string };
      setOllamaOutput(data.response || 'Réponse vide reçue depuis Ollama.');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'connexion impossible';
      setOllamaOutput(`Impossible de joindre Ollama local (${ollamaSettings.baseUrl}) : ${msg}`);
    } finally {
      setOllamaLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/60 backdrop-blur-[1px]" onClick={onClose}>
      <aside
        className="flex h-full w-full max-w-2xl flex-col border-l border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label={`Détail de la règle ${rule.code}`}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{rule.code}</span>
              <span aria-hidden="true">·</span>
              <span>{framework?.name ?? 'Référentiel'}</span>
              <span aria-hidden="true">·</span>
              <span className={CRITICALITY_META[rule.criticality].textClass}>
                {CRITICALITY_META[rule.criticality].label}
              </span>
            </div>
            <h2 className="mt-1.5 text-lg font-semibold leading-snug text-slate-900 dark:text-slate-100">
              {rule.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer le panneau"
            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable body */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {/* Quick actions */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onOpenExecution(rule.id)}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
            >
              <Play className="h-3.5 w-3.5" />
              Simuler / Exécuter
            </button>
            <button
              type="button"
              onClick={() => onToggleScriptQueue(rule.id)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Terminal className="h-3.5 w-3.5" />
              {inScriptQueue ? 'Retirer du script' : 'Ajouter au script'}
            </button>
            <button
              type="button"
              onClick={handleAskOllama}
              disabled={ollamaLoading}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {ollamaLoading ? 'Analyse locale…' : 'Expliquer (Ollama)'}
            </button>
          </div>

          {ollamaOutput && (
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs leading-relaxed text-slate-700 dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300">
              <div className="mb-1 font-medium text-slate-900 dark:text-slate-100">
                Assistant local Ollama ({ollamaSettings.enabled ? ollamaSettings.model : 'désactivé'})
              </div>
              <p className="whitespace-pre-wrap">{ollamaOutput}</p>
            </div>
          )}

          {/* OS Target Association (Core requested feature!) */}
          <section className="space-y-2.5 border-t border-slate-200 pt-5 dark:border-slate-800">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Cibles OS associées
              </h3>
              <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
                {rule.osTargets.length} sélectionnée(s)
              </span>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Activez ou désactivez les systèmes auxquels cette règle s’applique. Le score de conformité par OS est recalculé instantanément.
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {OS_TARGETS.map((os) => {
                const checked = rule.osTargets.includes(os.id);
                return (
                  <label
                    key={os.id}
                    className={`flex cursor-pointer items-center justify-between rounded-md border px-3 py-2 text-xs transition-colors ${
                      checked
                        ? 'border-blue-600 bg-blue-600/8 text-slate-900 dark:border-blue-500/80 dark:text-slate-100'
                        : 'border-slate-200 text-slate-600 hover:border-slate-300 dark:border-slate-800 dark:text-slate-400 dark:hover:border-slate-700'
                    }`}
                  >
                    <span className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => onToggleOsTarget(rule.id, os.id)}
                        className="accent-blue-600"
                      />
                      <span className="font-medium">{os.label}</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {os.defaultShell}
                    </span>
                  </label>
                );
              })}
            </div>
          </section>

          {/* Compliance Status evaluation */}
          <section className="space-y-2.5 border-t border-slate-200 pt-5 dark:border-slate-800">
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              Évaluation de conformité
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {(['compliant', 'partial', 'non_compliant', 'waived', 'not_assessed'] as ComplianceStatus[]).map(
                (st) => {
                  const active = rule.status === st;
                  return (
                    <button
                      key={st}
                      type="button"
                      onClick={() => handleStatusClick(st)}
                      className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                        active
                          ? 'border-blue-600 bg-blue-600/12 text-blue-700 dark:border-blue-500 dark:text-blue-300'
                          : 'border-slate-200 text-slate-600 hover:bg-slate-100 dark:border-slate-800 dark:text-slate-400 dark:hover:bg-slate-800'
                      }`}
                    >
                      {STATUS_META[st].label}
                    </button>
                  );
                },
              )}
            </div>

            {rule.status === 'waived' && rule.waiver && !showWaiverForm && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-1 dark:border-slate-800 dark:bg-slate-900/50">
                <div className="flex items-center justify-between font-medium text-slate-900 dark:text-slate-100">
                  <span>Dérogation documentée</span>
                  <span
                    className={
                      waiverState === 'expired'
                        ? 'text-red-600 dark:text-red-400'
                        : waiverState === 'expiring_soon'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-indigo-600 dark:text-indigo-400'
                    }
                  >
                    Échéance : {rule.waiver.expiresAt}
                    {waiverState === 'expired' ? ' (expirée)' : ''}
                  </span>
                </div>
                <p className="text-slate-700 dark:text-slate-300">{rule.waiver.reason}</p>
                {rule.waiver.compensatingControl && (
                  <p className="text-slate-600 dark:text-slate-400">
                    Mesure compensatoire : {rule.waiver.compensatingControl}
                  </p>
                )}
              </div>
            )}

            {showWaiverForm && (
              <form
                onSubmit={handleSaveWaiver}
                className="space-y-3 rounded-md border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900/60"
              >
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Justification obligatoire de dérogation
                </div>
                <textarea
                  required
                  value={waiverReason}
                  onChange={(e) => setWaiverReason(e.target.value)}
                  rows={2}
                  placeholder="Expliquer la contrainte technique ou métier..."
                  className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <label className="block space-y-1">
                    <span className="text-xs text-slate-600 dark:text-slate-400">Date d’expiration</span>
                    <input
                      type="date"
                      required
                      value={waiverExpiry}
                      onChange={(e) => setWaiverExpiry(e.target.value)}
                      className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-xs text-slate-600 dark:text-slate-400">Approuvé par</span>
                    <input
                      type="text"
                      value={waiverApprover}
                      onChange={(e) => setWaiverApprover(e.target.value)}
                      className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                    />
                  </label>
                </div>
                <input
                  type="text"
                  value={waiverCompensating}
                  onChange={(e) => setWaiverCompensating(e.target.value)}
                  placeholder="Mesure compensatoire (optionnel)"
                  className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowWaiverForm(false)}
                    className="rounded-md px-3 py-1.5 text-xs text-slate-600 hover:bg-slate-200 dark:text-slate-400 dark:hover:bg-slate-800"
                  >
                    Annuler
                  </button>
                  <button
                    type="submit"
                    className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700"
                  >
                    Enregistrer la dérogation
                  </button>
                </div>
              </form>
            )}
          </section>

          {/* Description, risk, impact */}
          <section className="space-y-4 border-t border-slate-200 pt-5 text-xs leading-relaxed dark:border-slate-800">
            <div>
              <h3 className="font-semibold text-slate-900 dark:text-slate-100">Description</h3>
              <p className="mt-1 text-slate-700 dark:text-slate-300">{rule.description}</p>
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <h3 className="font-semibold text-slate-900 dark:text-slate-100">Description du risque</h3>
                <p className="mt-1 text-slate-700 dark:text-slate-300">{rule.riskDescription}</p>
              </div>
              <div>
                <h3 className="font-semibold text-slate-900 dark:text-slate-100">Impact potentiel</h3>
                <p className="mt-1 text-slate-700 dark:text-slate-300">{rule.potentialImpact}</p>
              </div>
            </div>
            {(rule.configPath || rule.expectedValue) && (
              <div className="flex flex-wrap gap-x-6 gap-y-2 text-xs text-slate-600 dark:text-slate-400">
                {rule.configPath && (
                  <div>
                    Cible fichier/clé : <span className="font-mono text-slate-900 dark:text-slate-200">{rule.configPath}</span>
                  </div>
                )}
                {rule.expectedValue && (
                  <div>
                    Valeur attendue : <span className="font-mono text-slate-900 dark:text-slate-200">{rule.expectedValue}</span>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Commands */}
          <section className="space-y-3 border-t border-slate-200 pt-5 dark:border-slate-800">
            {[
              { key: 'apply', label: "Commande d’application", cmd: rule.applyCommand },
              { key: 'verify', label: 'Commande de vérification', cmd: rule.verifyCommand },
              { key: 'rollback', label: 'Commande de rollback (retour arrière)', cmd: rule.rollbackCommand },
            ].map((block) => (
              <div key={block.key} className="space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{block.label}</span>
                  <button
                    type="button"
                    onClick={() => copyCommand(block.key, block.cmd)}
                    className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  >
                    {copiedKey === block.key ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                        Copié
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        Copier
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-md border border-slate-200 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100 dark:border-slate-800">
                  <code>{block.cmd}</code>
                </pre>
              </div>
            ))}
          </section>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-200 px-6 py-3.5 dark:border-slate-800">
          <button
            type="button"
            onClick={() => {
              onDeleteRule(rule.id);
              onClose();
            }}
            className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium text-red-600 hover:bg-red-500/10 dark:text-red-400"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Supprimer la règle
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-200 px-4 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            Fermer
          </button>
        </div>
      </aside>
    </div>
  );
};
