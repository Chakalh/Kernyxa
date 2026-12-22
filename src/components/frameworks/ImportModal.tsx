import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  Upload,
  X,
} from 'lucide-react';
import { CRITICALITY_META, OS_TARGETS } from '../../data/catalog';
import { IMPORT_TEMPLATES } from '../../data/importTemplates';
import type {
  OsTargetId,
  SecurityFramework,
  SecurityRule,
} from '../../types';
import { parseFrameworkImport } from '../../utils/parser';

interface ImportModalProps {
  open: boolean;
  onClose: () => void;
  frameworks: SecurityFramework[];
  existingRules: SecurityRule[];
  onCommitImport: (payload: {
    targetFrameworkId: string;
    newFramework?: SecurityFramework;
    rules: SecurityRule[];
    duplicateStrategy: 'skip' | 'replace';
    format: 'json' | 'yaml';
    fileName: string;
  }) => void;
}

export const ImportModal: React.FC<ImportModalProps> = ({
  open,
  onClose,
  frameworks,
  existingRules,
  onCommitImport,
}) => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [rawText, setRawText] = useState(IMPORT_TEMPLATES[0].content);
  const [fileName, setFileName] = useState('cis-ubuntu-22.yaml');
  const [mode, setMode] = useState<'create' | 'existing'>('create');
  const [targetFrameworkId, setTargetFrameworkId] = useState(frameworks[0]?.id ?? 'fw-custom');
  const [defaultOsTargets, setDefaultOsTargets] = useState<OsTargetId[]>(['linux-debian']);
  const [duplicateStrategy, setDuplicateStrategy] = useState<'skip' | 'replace'>('replace');
  const [isDragging, setIsDragging] = useState(false);

  const existingCodes = useMemo(
    () => new Set(existingRules.map((r) => r.code.toLowerCase())),
    [existingRules],
  );

  const parsed = useMemo(() => {
    const tempFwId = mode === 'existing' ? targetFrameworkId : 'fw-pending-import';
    return parseFrameworkImport(rawText, {
      fileName,
      targetFrameworkId: tempFwId,
      defaultOsTargets,
      existingCodes,
    });
  }, [rawText, fileName, mode, targetFrameworkId, defaultOsTargets, existingCodes]);

  const errorCount = parsed.issues.filter((i) => i.level === 'error').length;
  const warningCount = parsed.issues.filter((i) => i.level === 'warning').length;

  if (!open) return null;

  const handleFileRead = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      setRawText(content);
      setFileName(file.name);
    };
    reader.readAsText(file);
  };

  const toggleDefaultOs = (id: OsTargetId) => {
    setDefaultOsTargets((prev) =>
      prev.includes(id)
        ? prev.length > 1
          ? prev.filter((item) => item !== id)
          : prev
        : [...prev, id],
    );
  };

  const handleConfirm = () => {
    if (errorCount > 0 || parsed.rules.length === 0) return;

    let finalFrameworkId = targetFrameworkId;
    let newFramework: SecurityFramework | undefined;

    if (mode === 'create') {
      const meta = parsed.frameworkMeta;
      finalFrameworkId = `fw-${Date.now().toString(36)}`;
      newFramework = {
        id: finalFrameworkId,
        code: meta?.code || `IMP-${Date.now().toString().slice(-4)}`,
        name: meta?.name || `Référentiel importé (${fileName})`,
        family: meta?.family || 'CUSTOM',
        version: meta?.version || '1.0',
        publisher: meta?.publisher || 'Import local',
        description: meta?.description || `Importé depuis ${fileName}`,
        defaultOsTargets: meta?.defaultOsTargets?.length ? meta.defaultOsTargets : defaultOsTargets,
        sourceFormat: parsed.format,
        importedAt: new Date().toISOString().slice(0, 10),
        updatedAt: new Date().toISOString().slice(0, 10),
      };
    }

    const finalRules = parsed.rules.map((r) => ({
      ...r,
      frameworkId: finalFrameworkId,
    }));

    onCommitImport({
      targetFrameworkId: finalFrameworkId,
      newFramework,
      rules: finalRules,
      duplicateStrategy,
      format: parsed.format,
      fileName,
    });
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="import-modal-title"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <div>
            <h2 id="import-modal-title" className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              Importer un référentiel JSON / YAML
            </h2>
            <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
              Analyse locale sécurisée (aucun envoi réseau). Validation du schéma et détection des doublons avant enregistrement.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer la fenêtre d'import"
            className="rounded-md p-2 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
          {/* Quick templates */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Modèles prêts à tester
            </span>
            <div className="flex flex-wrap items-center gap-2">
              {IMPORT_TEMPLATES.map((tpl) => (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => {
                    setRawText(tpl.content);
                    setFileName(`${tpl.id}.${tpl.format}`);
                    setMode('create');
                  }}
                  className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-blue-500 hover:text-blue-600 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-300 dark:hover:border-blue-500 dark:hover:text-blue-400 whitespace-nowrap"
                >
                  {tpl.label}
                </button>
              ))}
            </div>
          </div>

          {/* Upload dropzone + editor */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="lg:col-span-7 space-y-3">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setIsDragging(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) handleFileRead(file);
                }}
                className={`flex items-center justify-between rounded-md border border-dashed px-4 py-3 transition-colors ${
                  isDragging
                    ? 'border-blue-500 bg-blue-500/10'
                    : 'border-slate-300 bg-slate-50 dark:border-slate-700 dark:bg-slate-900/50'
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <Upload className="h-4 w-4 shrink-0 text-slate-500 dark:text-slate-400" />
                  <div className="truncate text-xs text-slate-700 dark:text-slate-300">
                    Déposer un fichier <span className="font-mono">.json</span>, <span className="font-mono">.yaml</span> ou <span className="font-mono">.yml</span> · Actuel :{' '}
                    <span className="font-mono font-medium text-slate-900 dark:text-slate-100">{fileName}</span>
                  </div>
                </div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".json,.yaml,.yml,application/json,text/yaml"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) handleFileRead(file);
                  }}
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="ml-3 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 whitespace-nowrap shrink-0"
                >
                  Parcourir
                </button>
              </div>

              <label className="block">
                <span className="sr-only">Contenu JSON ou YAML du référentiel</span>
                <textarea
                  value={rawText}
                  onChange={(e) => setRawText(e.target.value)}
                  spellCheck={false}
                  rows={13}
                  className="w-full rounded-md border border-slate-200 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100 focus:border-blue-500 focus:outline-none dark:border-slate-800"
                  placeholder="Coller un contenu JSON ou YAML structuré..."
                />
              </label>
            </div>

            {/* Right panel: target settings + validation */}
            <div className="lg:col-span-5 space-y-4">
              <div className="space-y-3 rounded-md border border-slate-200 p-4 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Destination de l’import
                </div>
                <div className="flex rounded-md bg-slate-100 p-1 dark:bg-slate-900">
                  <button
                    type="button"
                    onClick={() => setMode('create')}
                    className={`flex-1 rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      mode === 'create'
                        ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    Nouveau référentiel
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('existing')}
                    className={`flex-1 rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      mode === 'existing'
                        ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                    }`}
                  >
                    Existant
                  </button>
                </div>

                {mode === 'existing' ? (
                  <label className="block space-y-1">
                    <span className="text-xs text-slate-600 dark:text-slate-400">Référentiel cible</span>
                    <select
                      value={targetFrameworkId}
                      onChange={(e) => setTargetFrameworkId(e.target.value)}
                      className="w-full rounded-md border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                    >
                      {frameworks.map((fw) => (
                        <option key={fw.id} value={fw.id}>
                          {fw.name} ({fw.code})
                        </option>
                      ))}
                    </select>
                  </label>
                ) : (
                  <div className="text-xs text-slate-600 dark:text-slate-400 space-y-1">
                    <div>
                      Nom détecté :{' '}
                      <span className="font-medium text-slate-900 dark:text-slate-100">
                        {parsed.frameworkMeta?.name || `Référentiel (${fileName})`}
                      </span>
                    </div>
                    <div>
                      Famille : <span className="font-mono">{parsed.frameworkMeta?.family || 'CUSTOM'}</span> · Format :{' '}
                      <span className="font-mono uppercase">{parsed.format}</span>
                    </div>
                  </div>
                )}

                <div className="space-y-1.5 pt-1">
                  <div className="text-xs text-slate-600 dark:text-slate-400">
                    Cibles OS par défaut (si absentes d’une règle)
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {OS_TARGETS.map((os) => {
                      const active = defaultOsTargets.includes(os.id);
                      return (
                        <button
                          key={os.id}
                          type="button"
                          onClick={() => toggleDefaultOs(os.id)}
                          className={`rounded border px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                            active
                              ? 'border-blue-600 bg-blue-600/10 text-blue-700 dark:border-blue-500 dark:text-blue-300'
                              : 'border-slate-200 text-slate-600 hover:border-slate-400 dark:border-slate-700 dark:text-slate-400'
                          }`}
                        >
                          {os.shortLabel}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-1 pt-1">
                  <div className="text-xs text-slate-600 dark:text-slate-400">Si un identifiant existe déjà</div>
                  <div className="flex items-center gap-4 text-xs text-slate-700 dark:text-slate-300">
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="dup"
                        checked={duplicateStrategy === 'replace'}
                        onChange={() => setDuplicateStrategy('replace')}
                      />
                      Mettre à jour
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input
                        type="radio"
                        name="dup"
                        checked={duplicateStrategy === 'skip'}
                        onChange={() => setDuplicateStrategy('skip')}
                      />
                      Ignorer
                    </label>
                  </div>
                </div>
              </div>

              {/* Live validation summary */}
              <div className="rounded-md border border-slate-200 p-4 dark:border-slate-800 space-y-2.5">
                <div className="flex items-center justify-between text-xs font-semibold text-slate-900 dark:text-slate-100">
                  <span className="flex items-center gap-1.5">
                    {errorCount > 0 ? (
                      <AlertTriangle className="h-3.5 w-3.5 text-red-500" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                    )}
                    Validation en direct
                  </span>
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                    {parsed.rules.length} règle(s)
                  </span>
                </div>

                <div className="text-xs text-slate-600 dark:text-slate-400">
                  {errorCount} erreur(s) · {warningCount} avertissement(s) · {parsed.duplicateCodes.length} doublon(s)
                </div>

                {parsed.issues.length > 0 && (
                  <ul className="max-h-32 overflow-y-auto space-y-1 text-xs">
                    {parsed.issues.map((issue, i) => (
                      <li
                        key={i}
                        className={
                          issue.level === 'error'
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }
                      >
                        <span className="font-mono">{issue.path}</span> — {issue.message}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </div>

          {/* Preview parsed rules */}
          {parsed.rules.length > 0 && (
            <div className="rounded-md border border-slate-200 dark:border-slate-800 overflow-hidden">
              <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-4 py-2 text-xs font-medium text-slate-700 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-300">
                <span className="flex items-center gap-1.5">
                  <FileCode2 className="h-3.5 w-3.5" />
                  Aperçu des règles analysées
                </span>
                <span className="font-mono tabular-nums">{parsed.rules.length}</span>
              </div>
              <div className="max-h-48 overflow-y-auto overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50/70 text-slate-600 dark:bg-slate-900/40 dark:text-slate-400">
                    <tr>
                      <th className="px-4 py-2 font-medium">Code</th>
                      <th className="px-4 py-2 font-medium">Intitulé</th>
                      <th className="px-4 py-2 font-medium">Criticité</th>
                      <th className="px-4 py-2 font-medium">Cibles OS associées</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {parsed.rules.map((r) => (
                      <tr key={r.id}>
                        <td className="px-4 py-2 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {r.code}
                        </td>
                        <td className="px-4 py-2 text-slate-700 dark:text-slate-300">{r.title}</td>
                        <td className={`px-4 py-2 whitespace-nowrap ${CRITICALITY_META[r.criticality].textClass}`}>
                          {CRITICALITY_META[r.criticality].label}
                        </td>
                        <td className="px-4 py-2 text-slate-600 dark:text-slate-400">
                          {r.osTargets.join(', ')}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between border-t border-slate-200 px-6 py-4 dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Annuler
          </button>
          <button
            type="button"
            disabled={errorCount > 0 || parsed.rules.length === 0}
            onClick={handleConfirm}
            className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap"
          >
            Importer {parsed.rules.length} règle(s)
          </button>
        </div>
      </div>
    </div>
  );
};
