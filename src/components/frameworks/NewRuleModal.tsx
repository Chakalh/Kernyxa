import React, { useState } from 'react';
import { X } from 'lucide-react';
import { OS_TARGETS, RULE_CATEGORIES } from '../../data/catalog';
import type {
  Criticality,
  OsTargetId,
  RuleCategory,
  SecurityFramework,
  SecurityRule,
} from '../../types';

interface NewRuleModalProps {
  open: boolean;
  onClose: () => void;
  frameworks: SecurityFramework[];
  defaultFrameworkId: string;
  onAddRule: (rule: SecurityRule) => void;
}

export const NewRuleModal: React.FC<NewRuleModalProps> = ({
  open,
  onClose,
  frameworks,
  defaultFrameworkId,
  onAddRule,
}) => {
  const [code, setCode] = useState('');
  const [title, setTitle] = useState('');
  const [frameworkId, setFrameworkId] = useState(defaultFrameworkId || frameworks[0]?.id || '');
  const [category, setCategory] = useState<RuleCategory>('Accès & SSH');
  const [criticality, setCriticality] = useState<Criticality>('high');
  const [osTargets, setOsTargets] = useState<OsTargetId[]>(['linux-debian']);
  const [riskDescription, setRiskDescription] = useState('');
  const [potentialImpact, setPotentialImpact] = useState('');
  const [applyCommand, setApplyCommand] = useState('');
  const [verifyCommand, setVerifyCommand] = useState('');
  const [rollbackCommand, setRollbackCommand] = useState('');

  if (!open) return null;

  const toggleOs = (id: OsTargetId) => {
    setOsTargets((prev) =>
      prev.includes(id) ? (prev.length > 1 ? prev.filter((x) => x !== id) : prev) : [...prev, id],
    );
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!code.trim() || !title.trim()) return;
    const rule: SecurityRule = {
      id: `custom-${Date.now().toString(36)}`,
      code: code.trim(),
      frameworkId: frameworkId || frameworks[0].id,
      title: title.trim(),
      category,
      criticality,
      osTargets,
      description: title.trim(),
      riskDescription: riskDescription.trim() || 'À documenter selon le contexte opérationnel.',
      potentialImpact: potentialImpact.trim() || 'Valider en pré-production avant déploiement.',
      applyCommand: applyCommand.trim() || '# Commande à définir',
      verifyCommand: verifyCommand.trim() || '# Vérification à définir',
      rollbackCommand: rollbackCommand.trim() || '# Rollback à définir',
      status: 'not_assessed',
      lastCheckedAt: new Date().toISOString(),
    };
    onAddRule(rule);
    setCode('');
    setTitle('');
    setRiskDescription('');
    setPotentialImpact('');
    setApplyCommand('');
    setVerifyCommand('');
    setRollbackCommand('');
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
    >
      <form
        onSubmit={handleSubmit}
        className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Ajouter une règle de sécurité
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4 text-xs">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Identifiant *</span>
              <input
                required
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="EX: CUSTOM-SSH-01"
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
            <label className="space-y-1 sm:col-span-2">
              <span className="text-slate-600 dark:text-slate-400">Intitulé *</span>
              <input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Désactiver les algorithmes SSH faibles"
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Référentiel</span>
              <select
                value={frameworkId}
                onChange={(e) => setFrameworkId(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {frameworks.map((fw) => (
                  <option key={fw.id} value={fw.id}>
                    {fw.code}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Catégorie</span>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as RuleCategory)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                {RULE_CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Criticité</span>
              <select
                value={criticality}
                onChange={(e) => setCriticality(e.target.value as Criticality)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              >
                <option value="critical">Critique</option>
                <option value="high">Élevé</option>
                <option value="medium">Moyen</option>
                <option value="low">Faible</option>
              </select>
            </label>
          </div>

          <div className="space-y-1.5">
            <span className="text-slate-600 dark:text-slate-400">Cibles OS associées</span>
            <div className="flex flex-wrap gap-1.5">
              {OS_TARGETS.map((os) => (
                <button
                  key={os.id}
                  type="button"
                  onClick={() => toggleOs(os.id)}
                  className={`rounded border px-2.5 py-1 text-xs font-medium transition-colors ${
                    osTargets.includes(os.id)
                      ? 'border-blue-600 bg-blue-600/12 text-blue-700 dark:border-blue-500 dark:text-blue-300'
                      : 'border-slate-200 text-slate-600 dark:border-slate-700 dark:text-slate-400'
                  }`}
                >
                  {os.shortLabel}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Description du risque</span>
              <textarea
                rows={2}
                value={riskDescription}
                onChange={(e) => setRiskDescription(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Impact potentiel</span>
              <textarea
                rows={2}
                value={potentialImpact}
                onChange={(e) => setPotentialImpact(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
          </div>

          <label className="block space-y-1">
            <span className="text-slate-600 dark:text-slate-400">Commande d’application</span>
            <input
              value={applyCommand}
              onChange={(e) => setApplyCommand(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </label>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Commande de vérification</span>
              <input
                value={verifyCommand}
                onChange={(e) => setVerifyCommand(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Commande de rollback</span>
              <input
                value={rollbackCommand}
                onChange={(e) => setRollbackCommand(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
            </label>
          </div>
        </div>

        <div className="flex justify-end gap-2 border-t border-slate-200 px-6 py-4 dark:border-slate-800">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            Annuler
          </button>
          <button
            type="submit"
            className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-700"
          >
            Créer la règle
          </button>
        </div>
      </form>
    </div>
  );
};
