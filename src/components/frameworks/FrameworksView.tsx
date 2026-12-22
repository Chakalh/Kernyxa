import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Plus,
  Search,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  CRITICALITY_META,
  FRAMEWORK_FAMILY_META,
  OS_TARGET_MAP,
  OS_TARGETS,
  RULE_CATEGORIES,
  STATUS_META,
} from '../../data/catalog';
import type {
  ComplianceStatus,
  Criticality,
  OllamaSettings,
  OsTargetId,
  RuleCategory,
  SecurityFramework,
  SecurityRule,
  WaiverInfo,
} from '../../types';
import {
  evaluateByFramework,
  evaluateByOsTarget,
  evaluateCompliance,
  getStatusLabel,
  getWaiverState,
} from '../../utils/compliance';
import { serializeFrameworkExport, triggerFileDownload } from '../../utils/parser';
import { ImportModal } from './ImportModal';
import { NewRuleModal } from './NewRuleModal';
import { RuleDetailDrawer } from './RuleDetailDrawer';

interface FrameworksViewProps {
  frameworks: SecurityFramework[];
  rules: SecurityRule[];
  selectedScriptRuleIds: string[];
  ollamaSettings: OllamaSettings;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  onCommitImport: (payload: {
    targetFrameworkId: string;
    newFramework?: SecurityFramework;
    rules: SecurityRule[];
    duplicateStrategy: 'skip' | 'replace';
    format: 'json' | 'yaml';
    fileName: string;
  }) => void;
  onAddRule: (rule: SecurityRule) => void;
  onDeleteRule: (ruleId: string) => void;
  onDeleteFramework: (frameworkId: string) => void;
  onToggleRuleOsTarget: (ruleId: string, osId: OsTargetId) => void;
  onBulkAssignOsTarget: (ruleIds: string[], osId: OsTargetId) => void;
  onUpdateRuleStatus: (ruleId: string, status: ComplianceStatus, waiver?: WaiverInfo) => void;
  onBulkUpdateStatus: (ruleIds: string[], status: ComplianceStatus) => void;
  onToggleScriptQueue: (ruleId: string) => void;
  onBulkAddToScriptQueue: (ruleIds: string[]) => void;
  onOpenExecution: (ruleId: string) => void;
}

export const FrameworksView: React.FC<FrameworksViewProps> = ({
  frameworks,
  rules,
  selectedScriptRuleIds,
  ollamaSettings,
  searchInputRef,
  onCommitImport,
  onAddRule,
  onDeleteRule,
  onDeleteFramework,
  onToggleRuleOsTarget,
  onBulkAssignOsTarget,
  onUpdateRuleStatus,
  onBulkUpdateStatus,
  onToggleScriptQueue,
  onBulkAddToScriptQueue,
  onOpenExecution,
}) => {
  const [selectedFrameworkId, setSelectedFrameworkId] = useState<string>('all');
  const [selectedOsTarget, setSelectedOsTarget] = useState<OsTargetId | 'all'>('all');
  const [selectedCriticality, setSelectedCriticality] = useState<Criticality | 'all'>('all');
  const [selectedStatus, setSelectedStatus] = useState<ComplianceStatus | 'all'>('all');
  const [selectedCategory, setSelectedCategory] = useState<RuleCategory | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [checkedRuleIds, setCheckedRuleIds] = useState<string[]>([]);
  const [activeRuleId, setActiveRuleId] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [newRuleOpen, setNewRuleOpen] = useState(false);
  const [bulkOsChoice, setBulkOsChoice] = useState<OsTargetId>('linux-debian');
  const [exportMenuOpen, setExportMenuOpen] = useState(false);

  const globalSummary = useMemo(() => evaluateCompliance(rules), [rules]);
  const frameworkSummaries = useMemo(
    () => evaluateByFramework(frameworks, rules),
    [frameworks, rules],
  );
  const osSummaries = useMemo(() => {
    const scoped =
      selectedFrameworkId === 'all'
        ? rules
        : rules.filter((r) => r.frameworkId === selectedFrameworkId);
    return evaluateByOsTarget(scoped);
  }, [rules, selectedFrameworkId]);

  const frameworkMap = useMemo(
    () => new Map(frameworks.map((f) => [f.id, f])),
    [frameworks],
  );

  const filteredRules = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return rules.filter((r) => {
      if (selectedFrameworkId !== 'all' && r.frameworkId !== selectedFrameworkId) return false;
      if (selectedOsTarget !== 'all' && !r.osTargets.includes(selectedOsTarget)) return false;
      if (selectedCriticality !== 'all' && r.criticality !== selectedCriticality) return false;
      if (selectedStatus !== 'all' && r.status !== selectedStatus) return false;
      if (selectedCategory !== 'all' && r.category !== selectedCategory) return false;
      if (q) {
        const hay = `${r.code} ${r.title} ${r.description} ${r.category} ${r.osTargets.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [
    rules,
    selectedFrameworkId,
    selectedOsTarget,
    selectedCriticality,
    selectedStatus,
    selectedCategory,
    searchQuery,
  ]);

  const scopedSummary = useMemo(() => evaluateCompliance(filteredRules), [filteredRules]);

  const activeRule = useMemo(
    () => rules.find((r) => r.id === activeRuleId) ?? null,
    [rules, activeRuleId],
  );

  const activeFramework =
    selectedFrameworkId !== 'all' ? frameworkMap.get(selectedFrameworkId) ?? null : null;

  const allFilteredChecked =
    filteredRules.length > 0 && filteredRules.every((r) => checkedRuleIds.includes(r.id));

  const toggleAllFiltered = () => {
    if (allFilteredChecked) {
      const visibleSet = new Set(filteredRules.map((r) => r.id));
      setCheckedRuleIds((prev) => prev.filter((id) => !visibleSet.has(id)));
    } else {
      const merged = new Set([...checkedRuleIds, ...filteredRules.map((r) => r.id)]);
      setCheckedRuleIds(Array.from(merged));
    }
  };

  const toggleRuleCheck = (id: string) => {
    setCheckedRuleIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleExport = (format: 'json' | 'yaml') => {
    const content = serializeFrameworkExport(activeFramework, filteredRules, format);
    const slug = activeFramework ? activeFramework.code.toLowerCase() : 'kernyxa-tous';
    triggerFileDownload(
      content,
      `${slug}.${format}`,
      format === 'json' ? 'application/json' : 'text/yaml',
    );
    setExportMenuOpen(false);
  };

  const resetFilters = () => {
    setSelectedFrameworkId('all');
    setSelectedOsTarget('all');
    setSelectedCriticality('all');
    setSelectedStatus('all');
    setSelectedCategory('all');
    setSearchQuery('');
  };

  return (
    <div className="space-y-6">
      {/* Header & primary toolbar */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Référentiels & conformité
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Importez des profils CIS, ANSSI ou NIST en JSON/YAML, associez chaque règle à ses cibles OS et évaluez la conformité pondérée.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="relative">
            <button
              type="button"
              onClick={() => setExportMenuOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Exporter
            </button>
            {exportMenuOpen && (
              <div
                className="absolute right-0 z-20 mt-1.5 w-44 rounded-md border border-slate-200 bg-white py-1 shadow-lg dark:border-slate-700 dark:bg-[#161e2a]"
                onMouseLeave={() => setExportMenuOpen(false)}
              >
                <button
                  type="button"
                  onClick={() => handleExport('yaml')}
                  className="block w-full px-3.5 py-2 text-left text-xs text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  Exporter en YAML (.yaml)
                </button>
                <button
                  type="button"
                  onClick={() => handleExport('json')}
                  className="block w-full px-3.5 py-2 text-left text-xs text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  Exporter en JSON (.json)
                </button>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => setNewRuleOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-800 dark:bg-[#111720] dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            Nouvelle règle
          </button>

          <button
            type="button"
            onClick={() => setImportOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-700 whitespace-nowrap"
          >
            <Upload className="h-3.5 w-3.5" />
            Importer JSON / YAML
          </button>
        </div>
      </div>

      {/* Global Compliance KPI Row (unboxed inner rhythm, single-elevation flat surface) */}
      <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-200 bg-slate-200 sm:grid-cols-2 xl:grid-cols-4 dark:border-slate-800 dark:bg-slate-800">
        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Conformité globale pondérée</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {globalSummary.weightedScore}%
            </span>
            <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
              {globalSummary.assessed}/{globalSummary.total} évaluées
            </span>
          </div>
          <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            <div
              className="h-full bg-blue-600 dark:bg-blue-500 transition-all duration-300"
              style={{ width: `${globalSummary.weightedScore}%` }}
            />
          </div>
        </div>

        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Contrôles conformes</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tabular-nums text-emerald-700 dark:text-emerald-400">
              {globalSummary.compliant}
            </span>
            <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
              · {globalSummary.partial} partiel(s)
            </span>
          </div>
          <div className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Pondération : Critique ×4 · Élevé ×3 · Moyen ×2 · Faible ×1
          </div>
        </div>

        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Écarts critiques ouverts</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tabular-nums text-red-600 dark:text-red-400">
              {globalSummary.criticalOpen}
            </span>
            <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
              · {globalSummary.nonCompliant} écart(s) total
            </span>
          </div>
          <div className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Priorité de remédiation immédiate
          </div>
        </div>

        <div className="bg-white p-5 dark:bg-[#111720]">
          <div className="text-xs text-slate-600 dark:text-slate-400">Dérogations & revues</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {globalSummary.waived}
            </span>
            {globalSummary.expiredWaivers > 0 ? (
              <span className="inline-flex items-center gap-1 text-xs font-medium text-red-600 dark:text-red-400">
                <AlertTriangle className="h-3.5 w-3.5" />
                {globalSummary.expiredWaivers} expirée(s)
              </span>
            ) : (
              <span className="text-xs text-slate-500 dark:text-slate-400">toutes valides</span>
            )}
          </div>
          <div className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            {globalSummary.expiringSoonWaivers} échéance(s) sous 14 jours
          </div>
        </div>
      </div>

      {/* Frameworks Selector Grid */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Référentiels chargés ({frameworks.length})
          </h2>
          {selectedFrameworkId !== 'all' && (
            <button
              type="button"
              onClick={() => setSelectedFrameworkId('all')}
              className="text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
            >
              Afficher tous les référentiels
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {frameworkSummaries.map(({ framework, summary }) => {
            const active = selectedFrameworkId === framework.id;
            const familyMeta = FRAMEWORK_FAMILY_META[framework.family];
            return (
              <div
                key={framework.id}
                onClick={() =>
                  setSelectedFrameworkId(active ? 'all' : framework.id)
                }
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedFrameworkId(active ? 'all' : framework.id);
                  }
                }}
                className={`group flex flex-col justify-between rounded-lg border p-4 text-left transition-colors cursor-pointer ${
                  active
                    ? 'border-blue-600 bg-blue-600/[0.06] dark:border-blue-500 dark:bg-blue-500/[0.08]'
                    : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#111720] dark:hover:border-slate-700'
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {familyMeta.shortLabel} · <span className="font-mono">{framework.version}</span>
                      {framework.sourceFormat && framework.sourceFormat !== 'built-in' && (
                        <> · <span className="uppercase">{framework.sourceFormat}</span></>
                      )}
                    </div>
                    <span className="font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {summary.weightedScore}%
                    </span>
                  </div>
                  <div className="mt-1.5 text-sm font-semibold leading-snug text-slate-900 dark:text-slate-100">
                    {framework.name}
                  </div>
                </div>

                <div className="mt-4 space-y-2">
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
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
                  <div className="flex items-center justify-between text-xs text-slate-500 tabular-nums dark:text-slate-400">
                    <span>
                      {summary.compliant}/{summary.total} conformes
                      {summary.criticalOpen > 0 ? ` · ${summary.criticalOpen} crit.` : ''}
                    </span>
                    {framework.sourceFormat !== 'built-in' && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onDeleteFramework(framework.id);
                          if (selectedFrameworkId === framework.id) setSelectedFrameworkId('all');
                        }}
                        aria-label={`Supprimer ${framework.name}`}
                        className="rounded p-1 text-slate-400 opacity-70 hover:bg-red-500/10 hover:text-red-500 hover:opacity-100"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* OS Target Association & Compliance Filter Bar */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111720] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            Conformité par cible OS (filtrer ou associer)
          </h2>
          <span className="text-xs text-slate-500 tabular-nums dark:text-slate-400">
            Périmètre filtré : {scopedSummary.weightedScore}% ({filteredRules.length} règle(s))
          </span>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setSelectedOsTarget('all')}
            className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
              selectedOsTarget === 'all'
                ? 'border-blue-600 bg-blue-600 text-white dark:border-blue-500 dark:bg-blue-600'
                : 'border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
            }`}
          >
            Toutes cibles ({selectedFrameworkId === 'all' ? rules.length : rules.filter((r) => r.frameworkId === selectedFrameworkId).length})
          </button>

          {osSummaries.map(({ os, summary }) => {
            const active = selectedOsTarget === os.id;
            return (
              <button
                key={os.id}
                type="button"
                onClick={() => setSelectedOsTarget(active ? 'all' : os.id)}
                className={`inline-flex items-center gap-2 rounded-md border px-3 py-1.5 text-xs transition-colors whitespace-nowrap ${
                  active
                    ? 'border-blue-600 bg-blue-600/12 font-medium text-blue-700 dark:border-blue-500 dark:text-blue-300'
                    : 'border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
                }`}
              >
                <span>{os.shortLabel}</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                  {summary.total > 0 ? `${summary.weightedScore}%` : '—'} ({summary.total})
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Search + Filters + Rules Table */}
      <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        {/* Toolbar */}
        <div className="flex flex-col gap-3 border-b border-slate-200 p-4 lg:flex-row lg:items-center lg:justify-between dark:border-slate-800">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Rechercher code, règle, commande ou OS… (Ctrl+K)"
              className="w-full rounded-md border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:bg-white focus:outline-none dark:border-slate-700 dark:bg-slate-900/70 dark:text-slate-100 dark:focus:bg-slate-950"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filtrer par criticité"
              value={selectedCriticality}
              onChange={(e) => setSelectedCriticality(e.target.value as Criticality | 'all')}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <option value="all">Toutes criticités</option>
              <option value="critical">Critique</option>
              <option value="high">Élevé</option>
              <option value="medium">Moyen</option>
              <option value="low">Faible</option>
            </select>

            <select
              aria-label="Filtrer par statut"
              value={selectedStatus}
              onChange={(e) => setSelectedStatus(e.target.value as ComplianceStatus | 'all')}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <option value="all">Tous statuts</option>
              <option value="compliant">Conforme</option>
              <option value="partial">Partiel</option>
              <option value="non_compliant">Non conforme</option>
              <option value="waived">Dérogation</option>
              <option value="not_assessed">Non évalué</option>
            </select>

            <select
              aria-label="Filtrer par catégorie"
              value={selectedCategory}
              onChange={(e) => setSelectedCategory(e.target.value as RuleCategory | 'all')}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
            >
              <option value="all">Toutes catégories</option>
              {RULE_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>

            {(selectedFrameworkId !== 'all' ||
              selectedOsTarget !== 'all' ||
              selectedCriticality !== 'all' ||
              selectedStatus !== 'all' ||
              selectedCategory !== 'all' ||
              searchQuery) && (
              <button
                type="button"
                onClick={resetFilters}
                className="px-2 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 whitespace-nowrap"
              >
                Réinitialiser
              </button>
            )}
          </div>
        </div>

        {/* Bulk Action Bar */}
        {checkedRuleIds.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-blue-500/20 bg-blue-600/[0.06] px-4 py-2.5 text-xs dark:bg-blue-500/10">
            <span className="font-medium text-slate-900 tabular-nums dark:text-slate-100">
              {checkedRuleIds.length} règle(s) sélectionnée(s)
            </span>
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5">
                <select
                  aria-label="Cible OS à associer en masse"
                  value={bulkOsChoice}
                  onChange={(e) => setBulkOsChoice(e.target.value as OsTargetId)}
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
                >
                  {OS_TARGETS.map((os) => (
                    <option key={os.id} value={os.id}>
                      {os.shortLabel}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={() => onBulkAssignOsTarget(checkedRuleIds, bulkOsChoice)}
                  className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700 whitespace-nowrap"
                >
                  Associer OS
                </button>
              </div>
              <button
                type="button"
                onClick={() => onBulkUpdateStatus(checkedRuleIds, 'compliant')}
                className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-emerald-400 whitespace-nowrap"
              >
                Marquer conformes
              </button>
              <button
                type="button"
                onClick={() => {
                  onBulkAddToScriptQueue(checkedRuleIds);
                  setCheckedRuleIds([]);
                }}
                className="inline-flex items-center gap-1 rounded bg-blue-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
              >
                <Terminal className="h-3 w-3" />
                Ajouter au script
              </button>
              <button
                type="button"
                onClick={() => setCheckedRuleIds([])}
                className="px-2 py-1 text-xs text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
              >
                Vider
              </button>
            </div>
          </div>
        )}

        {/* Table */}
        {filteredRules.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Aucune règle ne correspond aux filtres actifs
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Modifiez votre recherche, changez de cible OS ou importez un nouveau fichier JSON/YAML.
            </p>
            <div className="mt-4 flex justify-center gap-2">
              <button
                type="button"
                onClick={resetFilters}
                className="rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Réinitialiser les filtres
              </button>
              <button
                type="button"
                onClick={() => setImportOpen(true)}
                className="rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700"
              >
                Importer un référentiel
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50/70 text-slate-600 dark:border-slate-800 dark:bg-slate-900/40 dark:text-slate-400">
                <tr>
                  <th className="w-10 px-4 py-2.5">
                    <input
                      type="checkbox"
                      aria-label="Sélectionner toutes les règles visibles"
                      checked={allFilteredChecked}
                      onChange={toggleAllFiltered}
                      className="accent-blue-600"
                    />
                  </th>
                  <th className="px-3 py-2.5 font-medium">Identifiant</th>
                  <th className="px-3 py-2.5 font-medium">Contrôle & catégorie</th>
                  <th className="px-3 py-2.5 font-medium">Criticité</th>
                  <th className="px-3 py-2.5 font-medium">Cibles OS associées</th>
                  <th className="px-3 py-2.5 font-medium">Statut</th>
                  <th className="px-4 py-2.5 text-right font-medium">Script</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {filteredRules.map((rule) => {
                  const fw = frameworkMap.get(rule.frameworkId);
                  const checked = checkedRuleIds.includes(rule.id);
                  const inScript = selectedScriptRuleIds.includes(rule.id);
                  const waiverExpired =
                    rule.status === 'waived' && getWaiverState(rule.waiver?.expiresAt) === 'expired';

                  return (
                    <tr
                      key={rule.id}
                      onClick={() => setActiveRuleId(rule.id)}
                      className="cursor-pointer transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    >
                      <td
                        className="px-4 py-3"
                        onClick={(e) => {
                          e.stopPropagation();
                          toggleRuleCheck(rule.id);
                        }}
                      >
                        <input
                          type="checkbox"
                          aria-label={`Sélectionner ${rule.code}`}
                          checked={checked}
                          onChange={() => {}}
                          className="accent-blue-600"
                        />
                      </td>
                      <td className="px-3 py-3 align-top whitespace-nowrap">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {rule.code}
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {fw?.family ?? 'CUSTOM'}
                        </div>
                      </td>
                      <td className="px-3 py-3 align-top max-w-sm">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {rule.title}
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          {rule.category}
                          {rule.configPath ? ` · ${rule.configPath}` : ''}
                        </div>
                      </td>
                      <td
                        className={`px-3 py-3 align-top font-medium whitespace-nowrap ${CRITICALITY_META[rule.criticality].textClass}`}
                      >
                        {CRITICALITY_META[rule.criticality].label}
                      </td>
                      <td className="px-3 py-3 align-top text-slate-600 dark:text-slate-400 max-w-[220px]">
                        <div className="text-[11px] leading-relaxed">
                          {rule.osTargets.length > 0
                            ? rule.osTargets
                                .map((id) => OS_TARGET_MAP[id]?.shortLabel ?? id)
                                .join(' · ')
                            : 'Aucune cible associée'}
                        </div>
                      </td>
                      <td className="px-3 py-3 align-top whitespace-nowrap">
                        <span
                          className={`font-medium ${
                            waiverExpired
                              ? 'text-red-600 dark:text-red-400'
                              : STATUS_META[rule.status].textClass
                          }`}
                        >
                          {getStatusLabel(rule)}
                        </span>
                      </td>
                      <td
                        className="px-4 py-3 align-top text-right whitespace-nowrap"
                        onClick={(e) => {
                          e.stopPropagation();
                          onToggleScriptQueue(rule.id);
                        }}
                      >
                        <button
                          type="button"
                          className={`rounded border px-2 py-1 text-[11px] font-medium transition-colors ${
                            inScript
                              ? 'border-blue-600 bg-blue-600/10 text-blue-700 dark:border-blue-500 dark:text-blue-300'
                              : 'border-slate-200 text-slate-600 hover:border-slate-400 dark:border-slate-700 dark:text-slate-400'
                          }`}
                        >
                          {inScript ? 'Inclus' : 'Ajouter'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Modals & Drawers */}
      <ImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        frameworks={frameworks}
        existingRules={rules}
        onCommitImport={onCommitImport}
      />

      <NewRuleModal
        open={newRuleOpen}
        onClose={() => setNewRuleOpen(false)}
        frameworks={frameworks}
        defaultFrameworkId={selectedFrameworkId !== 'all' ? selectedFrameworkId : frameworks[0]?.id}
        onAddRule={onAddRule}
      />

      <RuleDetailDrawer
        rule={activeRule}
        framework={activeRule ? frameworkMap.get(activeRule.frameworkId) : undefined}
        inScriptQueue={activeRule ? selectedScriptRuleIds.includes(activeRule.id) : false}
        ollamaSettings={ollamaSettings}
        onClose={() => setActiveRuleId(null)}
        onToggleOsTarget={onToggleRuleOsTarget}
        onUpdateStatus={onUpdateRuleStatus}
        onToggleScriptQueue={onToggleScriptQueue}
        onOpenExecution={(id) => {
          setActiveRuleId(null);
          onOpenExecution(id);
        }}
        onDeleteRule={onDeleteRule}
      />
    </div>
  );
};
