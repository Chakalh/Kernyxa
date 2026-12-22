import React, { useMemo, useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { CRITICALITY_META, OS_TARGET_MAP } from '../../data/catalog';
import type { SecurityRule } from '../../types';
import { triggerFileDownload } from '../../utils/parser';
import { generateHardeningScript, type ScriptFormat } from '../../utils/scriptGenerator';

interface ScriptsViewProps {
  rules: SecurityRule[];
  selectedScriptRuleIds: string[];
  onToggleScriptQueue: (ruleId: string) => void;
  onSelectAllNonCompliant: () => void;
  onClearScriptQueue: () => void;
}

export const ScriptsView: React.FC<ScriptsViewProps> = ({
  rules,
  selectedScriptRuleIds,
  onToggleScriptQueue,
  onSelectAllNonCompliant,
  onClearScriptQueue,
}) => {
  const [format, setFormat] = useState<ScriptFormat>('bash');
  const [dryRun, setDryRun] = useState(true);
  const [includeVerify, setIncludeVerify] = useState(true);
  const [includeRollback, setIncludeRollback] = useState(true);
  const [copied, setCopied] = useState(false);

  const selectedRules = useMemo(
    () => rules.filter((r) => selectedScriptRuleIds.includes(r.id)),
    [rules, selectedScriptRuleIds],
  );

  const generatedCode = useMemo(
    () =>
      generateHardeningScript(selectedRules, {
        format,
        dryRun,
        includeVerify,
        includeRollback,
      }),
    [selectedRules, format, dryRun, includeVerify, includeRollback],
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(generatedCode);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleDownload = () => {
    const ext =
      format === 'bash' || format === 'adb'
        ? 'sh'
        : format === 'powershell'
          ? 'ps1'
          : format === 'mobileconfig'
            ? 'mobileconfig'
            : 'yml';
    triggerFileDownload(
      generatedCode,
      `kernyxa-${format}-${dryRun ? 'dryrun' : 'apply'}.${ext}`,
      format === 'mobileconfig' ? 'application/x-apple-aspen-config' : 'text/plain',
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Assistant & générateur de scripts
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Assemblez vos contrôles en scripts prêts à l’emploi (Bash, PowerShell, Ansible, ADB Android, profil iOS .mobileconfig) avec mode simulation dry-run.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onSelectAllNonCompliant}
            className="rounded-md border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Sélectionner tous les écarts
          </button>
          <button
            type="button"
            onClick={onClearScriptQueue}
            className="rounded-md border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Vider ({selectedRules.length})
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Rule checklist */}
        <section className="xl:col-span-5 overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-900 dark:border-slate-800 dark:text-slate-100">
            <span>Contrôles disponibles</span>
            <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {selectedRules.length} inclus
            </span>
          </div>
          <div className="max-h-[560px] overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800">
            {rules.map((rule) => {
              const checked = selectedScriptRuleIds.includes(rule.id);
              return (
                <label
                  key={rule.id}
                  className="flex cursor-pointer items-start gap-3 px-4 py-3 text-xs hover:bg-slate-50 dark:hover:bg-slate-800/40"
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => onToggleScriptQueue(rule.id)}
                    className="mt-0.5 accent-blue-600"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                        {rule.code}
                      </span>
                      <span className={CRITICALITY_META[rule.criticality].textClass}>
                        {CRITICALITY_META[rule.criticality].label}
                      </span>
                    </div>
                    <div className="mt-0.5 text-slate-700 dark:text-slate-300">{rule.title}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      {rule.osTargets.map((t) => OS_TARGET_MAP[t]?.shortLabel ?? t).join(' · ')}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </section>

        {/* Code generator panel */}
        <section className="xl:col-span-7 flex flex-col overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
            <div className="flex flex-wrap items-center rounded-md bg-slate-100 p-1 dark:bg-slate-900">
              {(
                [
                  { id: 'bash', label: 'Bash' },
                  { id: 'powershell', label: 'PowerShell' },
                  { id: 'ansible', label: 'Ansible YAML' },
                  { id: 'adb', label: 'ADB (Android)' },
                  { id: 'mobileconfig', label: 'iOS (.mobileconfig)' },
                ] as { id: ScriptFormat; label: string }[]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFormat(tab.id)}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    format === tab.id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copié' : 'Copier'}
              </button>
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" />
                Télécharger
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-5 border-b border-slate-200 px-4 py-2.5 text-xs text-slate-700 dark:border-slate-800 dark:text-slate-300">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={dryRun}
                onChange={(e) => setDryRun(e.target.checked)}
                className="accent-blue-600"
              />
              Mode simulation (dry-run)
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={includeVerify}
                onChange={(e) => setIncludeVerify(e.target.checked)}
                className="accent-blue-600"
              />
              Inclure vérifications
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={includeRollback}
                onChange={(e) => setIncludeRollback(e.target.checked)}
                className="accent-blue-600"
              />
              Documenter rollback
            </label>
          </div>

          <pre className="flex-1 overflow-auto bg-[#0b0f14] p-4 font-mono text-xs leading-relaxed text-slate-200 min-h-[420px] max-h-[540px]">
            <code>{generatedCode}</code>
          </pre>
        </section>
      </div>
    </div>
  );
};
