import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  Info,
  Lock,
  RefreshCw,
  ScanSearch,
  Terminal,
} from 'lucide-react';
import { CRITICALITY_META, OS_TARGET_MAP, STATUS_META } from '../../data/catalog';
import type { NavSection, SecurityRule } from '../../types';
import { evaluateCompliance } from '../../utils/compliance';
import { triggerFileDownload } from '../../utils/parser';
import {
  runLocalSystemScan,
  type ScanCheckStatus,
  type SystemScanReport,
} from '../../utils/systemScanner';

interface SystemScanViewProps {
  rules: SecurityRule[];
  onRecordScanAudit: (report: SystemScanReport, matchingRuleCount: number) => Promise<void>;
  onQueueRulesForScripts: (ruleIds: string[]) => void;
  onNavigate: (section: NavSection) => void;
  onOpenInstallModal: () => void;
}

const CHECK_STATUS_META: Record<
  ScanCheckStatus,
  { label: string; textClass: string; icon: React.ComponentType<{ className?: string }> }
> = {
  pass: {
    label: 'Validé',
    textClass: 'text-emerald-700 dark:text-emerald-400',
    icon: CheckCircle2,
  },
  warn: {
    label: 'À vérifier',
    textClass: 'text-amber-600 dark:text-amber-400',
    icon: AlertTriangle,
  },
  info: {
    label: 'Info',
    textClass: 'text-sky-700 dark:text-sky-400',
    icon: Info,
  },
  requires_native: {
    label: 'Natif requis',
    textClass: 'text-slate-500 dark:text-slate-400',
    icon: Lock,
  },
};

export const SystemScanView: React.FC<SystemScanViewProps> = ({
  rules,
  onRecordScanAudit,
  onQueueRulesForScripts,
  onNavigate,
  onOpenInstallModal,
}) => {
  const [report, setReport] = useState<SystemScanReport | null>(null);
  const [scanning, setScanning] = useState(false);

  const performScan = useCallback(
    async (recordAudit: boolean) => {
      setScanning(true);
      try {
        const result = await runLocalSystemScan();
        setReport(result);
        if (recordAudit) {
          const matching = rules.filter((r) => r.osTargets.includes(result.detectedOsTarget));
          await onRecordScanAudit(result, matching.length);
        }
      } finally {
        setScanning(false);
      }
    },
    [rules, onRecordScanAudit],
  );

  // Run an initial silent inspection on mount so the user sees immediate real values
  useEffect(() => {
    void performScan(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const compatibleRules = useMemo(() => {
    if (!report) return [];
    return rules.filter((r) => r.osTargets.includes(report.detectedOsTarget));
  }, [rules, report]);

  const compatibleSummary = useMemo(
    () => evaluateCompliance(compatibleRules),
    [compatibleRules],
  );

  const openCompatibleRuleIds = useMemo(
    () =>
      compatibleRules
        .filter((r) => r.status === 'non_compliant' || r.status === 'partial')
        .map((r) => r.id),
    [compatibleRules],
  );

  const passCount = report ? report.checks.filter((c) => c.status === 'pass').length : 0;
  const warnCount = report ? report.checks.filter((c) => c.status === 'warn').length : 0;
  const nativeOnlyCount = report
    ? report.checks.filter((c) => c.status === 'requires_native').length
    : 0;

  const handleExportJson = () => {
    if (!report) return;
    const payload = {
      generator: 'Kernyxa — Analyse système locale',
      report,
      compatibleOsTarget: report.detectedOsTarget,
      compatibleSummary,
      openRuleCodes: compatibleRules
        .filter((r) => r.status === 'non_compliant' || r.status === 'partial')
        .map((r) => r.code),
    };
    const dateSlug = report.timestamp.slice(0, 10);
    triggerFileDownload(
      JSON.stringify(payload, null, 2),
      `kernyxa-analyse-systeme-${dateSlug}.json`,
      'application/json',
    );
  };

  const detectedOsMeta = report ? OS_TARGET_MAP[report.detectedOsTarget] : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Analyse du système local
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Diagnostic réel de la machine où s’exécute Kernyxa et correspondance directe avec vos règles de durcissement.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={!report}
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Exporter JSON
          </button>
          <button
            type="button"
            disabled={scanning}
            onClick={() => void performScan(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-60 whitespace-nowrap"
          >
            {scanning ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <ScanSearch className="h-3.5 w-3.5" />
            )}
            {scanning ? 'Analyse en cours…' : 'Lancer l’analyse locale'}
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-200 bg-slate-200 sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800 dark:bg-slate-800">
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Système détecté</div>
          <div className="mt-1.5 font-display text-xl font-semibold text-slate-900 dark:text-slate-100 truncate">
            {report ? detectedOsMeta?.shortLabel ?? report.osLabel : '…'}
          </div>
          <div className="mt-2 text-xs text-slate-500 dark:text-slate-400 truncate">
            {report ? report.runtimeMode : 'Détection…'}
          </div>
        </div>
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Contrôles validés</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
            {passCount}
          </div>
          <div className="mt-2 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            sur {report ? report.checks.length - nativeOnlyCount : 0} vérifiable(s) ici
          </div>
        </div>
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Points d’attention</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
            {warnCount}
          </div>
          <div className="mt-2 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            {nativeOnlyCount} contrôle(s) OS natif requis
          </div>
        </div>
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Règles applicables</div>
          <div className="mt-1.5 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {compatibleRules.length}
          </div>
          <div className="mt-2 text-xs text-slate-500 tabular-nums dark:text-slate-400">
            Score référentiel : {compatibleSummary.weightedScore}%
          </div>
        </div>
      </div>

      {/* System Fingerprint + Source note */}
      {report && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          <section className="xl:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-[#111720]">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Empreinte matérielle & runtime
              </h2>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                {report.source === 'tauri-native' ? 'IPC Rust natif' : 'API navigateur'}
              </span>
            </div>

            <dl className="divide-y divide-slate-200 text-xs dark:divide-slate-800">
              {[
                ['Système / version', report.osVersion],
                ['Architecture CPU', report.architecture],
                [
                  'Cœurs logiques',
                  report.cpuCores !== null ? `${report.cpuCores} cœur(s)` : 'Non exposé',
                ],
                [
                  'Mémoire indicative',
                  report.memoryGb !== null ? `${report.memoryGb} Go` : 'Non exposée',
                ],
                ['Moteur / navigateur', report.browserLabel],
                ['Hôte', report.hostname],
                ['Fuseau / langue', `${report.timeZone} · ${report.locale}`],
                ['Écran', report.screenInfo],
                ['Horodatage', new Date(report.timestamp).toLocaleString('fr-FR')],
              ].map(([label, value]) => (
                <div key={label} className="flex items-center justify-between gap-4 py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
                  <dd className="text-right font-mono text-[11px] text-slate-900 dark:text-slate-100 truncate">
                    {value}
                  </dd>
                </div>
              ))}
            </dl>

            {report.source === 'browser-local' && (
              <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-2 dark:border-slate-800 dark:bg-[#0b0f14]/70">
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  Audit bas niveau OS (pare-feu, disque, SSH, noyau)
                </div>
                <p className="text-[11px] leading-relaxed text-slate-600 dark:text-slate-400">
                  Un navigateur ne peut pas lire les fichiers système ni exécuter de commandes root. Installez la version bureau native <strong>Tauri v2</strong> ou exportez un script d’audit adapté à <strong>{detectedOsMeta?.shortLabel}</strong>.
                </p>
                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    type="button"
                    onClick={onOpenInstallModal}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800"
                  >
                    Installer la version native
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      if (openCompatibleRuleIds.length > 0) {
                        onQueueRulesForScripts(openCompatibleRuleIds);
                      } else if (compatibleRules.length > 0) {
                        onQueueRulesForScripts(compatibleRules.map((r) => r.id));
                      }
                      onNavigate('scripts');
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-blue-700"
                  >
                    <Terminal className="h-3 w-3" />
                    Générer script d’audit
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* Diagnostic checks table */}
          <section className="xl:col-span-7 overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
            <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Résultats des contrôles locaux
              </h2>
              <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                {report.checks.length} contrôle(s)
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50/70 text-slate-600 dark:bg-slate-900/40 dark:text-slate-400">
                  <tr>
                    <th className="px-5 py-2.5 font-medium">Contrôle</th>
                    <th className="px-3 py-2.5 font-medium">Statut</th>
                    <th className="px-5 py-2.5 font-medium">Observation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {report.checks.map((check) => {
                    const meta = CHECK_STATUS_META[check.status];
                    const Icon = meta.icon;
                    return (
                      <tr key={check.id} className="align-top">
                        <td className="px-5 py-3">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {check.label}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                            {check.category} · {check.detail}
                          </div>
                        </td>
                        <td className="px-3 py-3 whitespace-nowrap">
                          <span className={`inline-flex items-center gap-1.5 font-medium ${meta.textClass}`}>
                            <Icon className="h-3.5 w-3.5 shrink-0" />
                            {meta.label}
                          </span>
                        </td>
                        <td className="px-5 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                          {check.value}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Matching Kernyxa Rules for Detected OS */}
      {report && (
        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Règles Kernyxa associées à {detectedOsMeta?.label ?? report.osLabel}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {openCompatibleRuleIds.length} écart(s) ouvert(s) identifié(s) dans vos référentiels pour cette plateforme.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {openCompatibleRuleIds.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    onQueueRulesForScripts(openCompatibleRuleIds);
                    onNavigate('scripts');
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
                >
                  <Terminal className="h-3.5 w-3.5" />
                  Préparer script ({openCompatibleRuleIds.length})
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate('frameworks')}
                className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:underline dark:text-blue-400 whitespace-nowrap"
              >
                Voir les référentiels
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {compatibleRules.length === 0 ? (
            <div className="px-5 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
              Aucune règle n’est encore associée à cette cible OS ({report.detectedOsTarget}).
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50/70 text-slate-600 dark:bg-slate-900/40 dark:text-slate-400">
                  <tr>
                    <th className="px-5 py-2.5 font-medium">Code</th>
                    <th className="px-3 py-2.5 font-medium">Contrôle</th>
                    <th className="px-3 py-2.5 font-medium">Criticité</th>
                    <th className="px-5 py-2.5 text-right font-medium">Statut référentiel</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {compatibleRules.map((rule) => (
                    <tr key={rule.id}>
                      <td className="px-5 py-3 font-mono font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {rule.code}
                      </td>
                      <td className="px-3 py-3 text-slate-700 dark:text-slate-300">
                        {rule.title}
                      </td>
                      <td className={`px-3 py-3 whitespace-nowrap ${CRITICALITY_META[rule.criticality].textClass}`}>
                        {CRITICALITY_META[rule.criticality].label}
                      </td>
                      <td className={`px-5 py-3 text-right font-medium whitespace-nowrap ${STATUS_META[rule.status].textClass}`}>
                        {STATUS_META[rule.status].label}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
};
