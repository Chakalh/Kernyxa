import React, { useMemo } from 'react';
import { AlertTriangle, ArrowRight } from 'lucide-react';
import { OS_TARGET_MAP } from '../../data/catalog';
import type {
  AuditLogEntry,
  ManagedHost,
  NavSection,
  SecurityFramework,
  SecurityRule,
} from '../../types';
import {
  daysUntilExpiry,
  evaluateByCriticality,
  evaluateByFramework,
  evaluateByOsTarget,
  evaluateCompliance,
  getWaiverState,
} from '../../utils/compliance';
import { shortHash } from '../../utils/crypto';

interface DashboardViewProps {
  frameworks: SecurityFramework[];
  rules: SecurityRule[];
  hosts: ManagedHost[];
  auditLogs: AuditLogEntry[];
  onNavigate: (section: NavSection) => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  frameworks,
  rules,
  hosts,
  auditLogs,
  onNavigate,
}) => {
  const global = useMemo(() => evaluateCompliance(rules), [rules]);
  const byFramework = useMemo(
    () => evaluateByFramework(frameworks, rules),
    [frameworks, rules],
  );
  const byOs = useMemo(
    () => evaluateByOsTarget(rules).filter((item) => item.summary.total > 0),
    [rules],
  );
  const byCriticality = useMemo(() => evaluateByCriticality(rules), [rules]);

  const waiverAlerts = useMemo(
    () =>
      rules
        .filter((r) => r.status === 'waived' && r.waiver?.expiresAt)
        .map((r) => ({
          rule: r,
          state: getWaiverState(r.waiver?.expiresAt),
          days: daysUntilExpiry(r.waiver!.expiresAt),
        }))
        .sort((a, b) => a.days - b.days),
    [rules],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Tableau de bord de durcissement
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Vue synthétique multi-OS, progression par référentiel et suivi des dérogations arrivant à échéance.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('scan')}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Analyser ce système
          </button>
          <button
            type="button"
            onClick={() => onNavigate('frameworks')}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
          >
            Gérer les référentiels
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Top KPI strip */}
      <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-200 bg-slate-200 sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800 dark:bg-slate-800">
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Score global de durcissement</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {global.weightedScore}%
          </div>
          <div className="mt-2 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {global.compliant} conforme(s) sur {global.assessed} évaluée(s)
          </div>
        </div>
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Machines suivies</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {hosts.length}
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Linux, Windows, macOS, Android, iOS, Docker
          </div>
        </div>
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Écarts critiques</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-red-600 dark:text-red-400">
            {global.criticalOpen}
          </div>
          <div className="mt-2 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {global.nonCompliant} non conforme(s) au total
          </div>
        </div>
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Dérogations à revoir</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
            {global.expiredWaivers + global.expiringSoonWaivers}
          </div>
          <div className="mt-2 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {global.expiredWaivers} expirée(s) · {global.expiringSoonWaivers} sous 14 j
          </div>
        </div>
      </div>

      {/* Main 2-column grid */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Scores by OS */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720] space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Score de conformité par cible OS
          </h2>
          <div className="space-y-3.5">
            {byOs.map(({ os, summary }) => (
              <div key={os.id} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-800 dark:text-slate-200">
                    {os.label}
                  </span>
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                    {summary.weightedScore}% · {summary.compliant}/{summary.total}
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div
                    className={`h-full transition-all duration-300 ${
                      summary.weightedScore >= 75
                        ? 'bg-emerald-600 dark:bg-emerald-500'
                        : summary.weightedScore >= 45
                          ? 'bg-amber-500'
                          : 'bg-red-600 dark:bg-red-500'
                    }`}
                    style={{ width: `${summary.weightedScore}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Scores by Framework */}
        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720] space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Score par référentiel de sécurité
          </h2>
          <div className="space-y-3.5">
            {byFramework.map(({ framework, summary }) => (
              <div key={framework.id} className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                    {framework.name}
                  </span>
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    {summary.weightedScore}% · {summary.total} règles
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div
                    className="h-full bg-blue-600 dark:bg-blue-500 transition-all duration-300"
                    style={{ width: `${summary.weightedScore}%` }}
                  />
                </div>
              </div>
            ))}
          </div>

          <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
            <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2.5">
              Répartition des écarts par criticité
            </div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {byCriticality.map(({ level, meta, summary }) => (
                <div key={level} className="space-y-0.5">
                  <div className={`text-xs font-medium ${meta.textClass}`}>{meta.label}</div>
                  <div className="font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {summary.nonCompliant + summary.partial}
                  </div>
                  <div className="text-[11px] text-slate-500 tabular-nums dark:text-slate-400">
                    sur {summary.total} règles
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>

      {/* Hosts + Waiver Alerts */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <section className="xl:col-span-2 overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Parc cible & score par machine
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50/70 text-slate-600 dark:bg-slate-900/40 dark:text-slate-400">
                <tr>
                  <th className="px-5 py-2.5 font-medium">Hôte</th>
                  <th className="px-3 py-2.5 font-medium">Système</th>
                  <th className="px-3 py-2.5 font-medium">Transport</th>
                  <th className="px-3 py-2.5 font-medium">Environnement</th>
                  <th className="px-5 py-2.5 text-right font-medium">Score OS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {hosts.map((host) => {
                  const osSummary = evaluateCompliance(
                    rules.filter((r) => r.osTargets.includes(host.osTarget)),
                  );
                  return (
                    <tr key={host.id}>
                      <td className="px-5 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {host.name}
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          {host.hostname}
                        </div>
                      </td>
                      <td className="px-3 py-3 text-slate-700 dark:text-slate-300">
                        {OS_TARGET_MAP[host.osTarget]?.shortLabel} · {host.osVersion}
                      </td>
                      <td className="px-3 py-3 font-mono uppercase text-slate-600 dark:text-slate-400">
                        {host.connectionType}
                      </td>
                      <td className="px-3 py-3 text-slate-600 dark:text-slate-400">
                        {host.environment}
                      </td>
                      <td className="px-5 py-3 text-right font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                        {osSummary.weightedScore}%
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        <section className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111720] space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Alertes dérogations
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
            >
              Voir tout
            </button>
          </div>
          {waiverAlerts.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Aucune dérogation active enregistrée.
            </p>
          ) : (
            <div className="space-y-3">
              {waiverAlerts.map(({ rule, state, days }) => (
                <div
                  key={rule.id}
                  className="border-b border-slate-200 pb-3 last:border-b-0 last:pb-0 dark:border-slate-800 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                      {rule.code}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 font-medium ${
                        state === 'expired'
                          ? 'text-red-600 dark:text-red-400'
                          : state === 'expiring_soon'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {state === 'expired' && <AlertTriangle className="h-3 w-3" />}
                      {state === 'expired'
                        ? `Expirée (${Math.abs(days)} j)`
                        : `Dans ${days} j`}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-600 dark:text-slate-400 line-clamp-2">
                    {rule.waiver?.reason}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Recent audit log entries */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Activité récente du journal d’audit
          </h2>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
          >
            Ouvrir le journal
          </button>
        </div>
        <div className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
          {auditLogs
            .slice(-4)
            .reverse()
            .map((entry) => (
              <div
                key={entry.id}
                className="flex flex-col gap-1 px-5 py-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    {entry.ruleCode}
                  </span>{' '}
                  <span className="text-slate-600 dark:text-slate-400">— {entry.action}</span>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {entry.target} · {new Date(entry.timestamp).toLocaleString('fr-FR')}
                  </div>
                </div>
                <span className="font-mono text-[11px] text-slate-500 tabular-nums dark:text-slate-400 whitespace-nowrap">
                  {shortHash(entry.entryHash, 10)}
                </span>
              </div>
            ))}
        </div>
      </section>
    </div>
  );
};
