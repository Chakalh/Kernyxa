import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Printer,
  ShieldCheck,
} from 'lucide-react';
import type {
  AuditLogEntry,
  ComplianceStatus,
  SecurityFramework,
  SecurityRule,
  WaiverInfo,
} from '../../types';
import { daysUntilExpiry, getWaiverState } from '../../utils/compliance';
import { shortHash, verifyAuditChain } from '../../utils/crypto';
import { triggerFileDownload } from '../../utils/parser';
import {
  exportAuditCsv,
  exportAuditHtmlReport,
  exportAuditMarkdown,
} from '../../utils/reportExporter';

interface AuditViewProps {
  frameworks: SecurityFramework[];
  rules: SecurityRule[];
  auditLogs: AuditLogEntry[];
  onUpdateRuleStatus: (ruleId: string, status: ComplianceStatus, waiver?: WaiverInfo) => void;
}

const RESULT_LABELS: Record<AuditLogEntry['result'], { label: string; cls: string }> = {
  compliant: { label: 'Conforme', cls: 'text-emerald-700 dark:text-emerald-400' },
  non_compliant: { label: 'Écart', cls: 'text-red-700 dark:text-red-400' },
  failed: { label: 'Échec', cls: 'text-red-700 dark:text-red-400' },
  rollback: { label: 'Rollback', cls: 'text-amber-700 dark:text-amber-400' },
  waived: { label: 'Dérogation', cls: 'text-indigo-700 dark:text-indigo-400' },
  dry_run: { label: 'Dry-run', cls: 'text-sky-700 dark:text-sky-400' },
  import: { label: 'Import', cls: 'text-blue-700 dark:text-blue-400' },
  snapshot: { label: 'Snapshot', cls: 'text-slate-700 dark:text-slate-300' },
  config_change: { label: 'Association', cls: 'text-slate-700 dark:text-slate-300' },
};

export const AuditView: React.FC<AuditViewProps> = ({
  frameworks,
  rules,
  auditLogs,
  onUpdateRuleStatus,
}) => {
  const [tab, setTab] = useState<'log' | 'waivers'>('log');
  const [chainCheck, setChainCheck] = useState<{
    valid: boolean;
    checkedCount: number;
    reason?: string;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);

  const waivedRules = useMemo(
    () =>
      rules
        .filter((r) => r.status === 'waived' && r.waiver)
        .map((r) => ({
          rule: r,
          state: getWaiverState(r.waiver?.expiresAt),
          days: r.waiver?.expiresAt ? daysUntilExpiry(r.waiver.expiresAt) : 0,
        }))
        .sort((a, b) => a.days - b.days),
    [rules],
  );

  const handleVerifyChain = async () => {
    setVerifying(true);
    const res = await verifyAuditChain(auditLogs);
    setChainCheck(res);
    setVerifying(false);
  };

  const handleExportHtml = () => {
    const html = exportAuditHtmlReport(frameworks, rules, auditLogs);
    triggerFileDownload(html, 'rapport-audit-kernyxa.html', 'text/html');
  };

  const handleExtendWaiver = (rule: SecurityRule) => {
    if (!rule.waiver) return;
    const next = new Date();
    next.setDate(next.getDate() + 90);
    onUpdateRuleStatus(rule.id, 'waived', {
      ...rule.waiver,
      expiresAt: next.toISOString().slice(0, 10),
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Journal d’audit & dérogations
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Registre local append-only chaîné par SHA-256, suivi des exceptions et export multi-format des rapports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() =>
              triggerFileDownload(
                exportAuditMarkdown(frameworks, rules, auditLogs),
                'rapport-audit-kernyxa.md',
                'text/markdown',
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Markdown
          </button>
          <button
            type="button"
            onClick={() =>
              triggerFileDownload(
                exportAuditCsv(frameworks, rules),
                'rapport-audit-kernyxa.csv',
                'text/csv;charset=utf-8',
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            CSV
          </button>
          <button
            type="button"
            onClick={() =>
              triggerFileDownload(
                JSON.stringify({ exportedAt: new Date().toISOString(), frameworks, rules, auditLogs }, null, 2),
                'rapport-audit-kernyxa.json',
                'application/json',
              )
            }
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            JSON
          </button>
          <button
            type="button"
            onClick={handleExportHtml}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
          >
            <Printer className="h-3.5 w-3.5" />
            HTML / PDF
          </button>
        </div>
      </div>

      {/* Sub-navigation tabs + chain verifier */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex rounded-md bg-slate-200/70 p-1 dark:bg-slate-900">
          <button
            type="button"
            onClick={() => setTab('log')}
            className={`rounded px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              tab === 'log'
                ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            Journal chaîné ({auditLogs.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('waivers')}
            className={`rounded px-3.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              tab === 'waivers'
                ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            Dérogations ({waivedRules.length})
          </button>
        </div>

        {tab === 'log' && (
          <div className="flex flex-wrap items-center gap-3">
            {chainCheck && (
              <span
                className={`inline-flex items-center gap-1.5 text-xs font-medium ${
                  chainCheck.valid
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-600 dark:text-red-400'
                }`}
              >
                {chainCheck.valid ? (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Intégrité valide ({chainCheck.checkedCount} entrées)
                  </>
                ) : (
                  <>
                    <AlertTriangle className="h-3.5 w-3.5" />
                    {chainCheck.reason}
                  </>
                )}
              </span>
            )}
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleVerifyChain()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {verifying ? 'Vérification…' : 'Vérifier la chaîne SHA-256'}
            </button>
          </div>
        )}
      </div>

      {tab === 'log' ? (
        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50/70 text-slate-600 dark:border-slate-800 dark:bg-slate-900/40 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5 font-medium">#</th>
                  <th className="px-3 py-2.5 font-medium">Horodatage</th>
                  <th className="px-3 py-2.5 font-medium">Cible & contrôle</th>
                  <th className="px-3 py-2.5 font-medium">Action</th>
                  <th className="px-3 py-2.5 font-medium">Résultat</th>
                  <th className="px-4 py-2.5 text-right font-medium">Hash SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {[...auditLogs].reverse().map((entry) => {
                  const resMeta = RESULT_LABELS[entry.result];
                  return (
                    <tr key={entry.id} className="align-top">
                      <td className="px-4 py-3 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {entry.index}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {new Date(entry.timestamp).toLocaleString('fr-FR')}
                      </td>
                      <td className="px-3 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {entry.ruleCode}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {entry.target}
                        </div>
                      </td>
                      <td className="px-3 py-3 max-w-md">
                        <div className="text-slate-800 dark:text-slate-200">{entry.action}</div>
                        <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {entry.beforeState} → {entry.afterState}
                        </div>
                      </td>
                      <td className={`px-3 py-3 font-medium whitespace-nowrap ${resMeta.cls}`}>
                        {resMeta.label}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {shortHash(entry.entryHash, 10)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          {waivedRules.length === 0 ? (
            <div className="px-6 py-12 text-center text-xs text-slate-500 dark:text-slate-400">
              Aucune dérogation enregistrée actuellement.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {waivedRules.map(({ rule, state, days }) => (
                <div
                  key={rule.id}
                  className="flex flex-col gap-4 p-5 lg:flex-row lg:items-start lg:justify-between text-xs"
                >
                  <div className="space-y-1.5 max-w-2xl">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {rule.code}
                      </span>
                      <span aria-hidden="true" className="text-slate-400">·</span>
                      <span className="font-medium text-slate-800 dark:text-slate-200">
                        {rule.title}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-300">
                      Justification : {rule.waiver?.reason}
                    </p>
                    {rule.waiver?.compensatingControl && (
                      <p className="text-slate-500 dark:text-slate-400">
                        Mesure compensatoire : {rule.waiver.compensatingControl}
                      </p>
                    )}
                    <div className="flex flex-wrap items-center gap-x-3 text-[11px] text-slate-500 dark:text-slate-400">
                      <span>Approuvé par : {rule.waiver?.approvedBy}</span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={
                          state === 'expired'
                            ? 'font-semibold text-red-600 dark:text-red-400'
                            : state === 'expiring_soon'
                              ? 'font-semibold text-amber-600 dark:text-amber-400'
                              : ''
                        }
                      >
                        Échéance : {rule.waiver?.expiresAt}{' '}
                        {state === 'expired'
                          ? `(expirée depuis ${Math.abs(days)} j)`
                          : `(dans ${days} j)`}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleExtendWaiver(rule)}
                      className="rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      Prolonger +90 j
                    </button>
                    <button
                      type="button"
                      onClick={() => onUpdateRuleStatus(rule.id, 'non_compliant')}
                      className="rounded-md border border-red-200 px-3 py-1.5 text-xs font-medium text-red-600 hover:bg-red-500/10 dark:border-red-900/60 dark:text-red-400 whitespace-nowrap"
                    >
                      Révoquer
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
};
