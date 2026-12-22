import { CRITICALITY_META, OS_TARGET_MAP } from '../data/catalog';
import { evaluateByFramework, evaluateByOsTarget, evaluateCompliance, getStatusLabel } from './compliance';
import type { AuditLogEntry, SecurityFramework, SecurityRule } from '../types';

export function exportAuditMarkdown(
  frameworks: SecurityFramework[],
  rules: SecurityRule[],
  logs: AuditLogEntry[],
): string {
  const global = evaluateCompliance(rules);
  const byFw = evaluateByFramework(frameworks, rules);
  const byOs = evaluateByOsTarget(rules).filter((item) => item.summary.total > 0);
  const fwMap = new Map(frameworks.map((f) => [f.id, f.code]));

  const lines: string[] = [
    '# Rapport d’audit de durcissement — Kernyxa',
    '',
    `Généré le : ${new Date().toLocaleString('fr-FR')}`,
    `Score global pondéré : **${global.weightedScore}%** (${global.compliant} conformes, ${global.partial} partiels, ${global.nonCompliant} écarts, ${global.waived} dérogations, ${global.notAssessed} non évalués)`,
    '',
    '## 1. Synthèse par référentiel',
    '',
    '| Référentiel | Famille | Règles | Score pondéré | Écarts critiques |',
    '| --- | --- | ---: | ---: | ---: |',
    ...byFw.map(
      ({ framework, summary }) =>
        `| ${framework.name} | ${framework.family} | ${summary.total} | ${summary.weightedScore}% | ${summary.criticalOpen} |`,
    ),
    '',
    '## 2. Synthèse par cible OS',
    '',
    '| Cible OS | Règles | Conformes | Écarts | Score pondéré |',
    '| --- | ---: | ---: | ---: | ---: |',
    ...byOs.map(
      ({ os, summary }) =>
        `| ${os.label} | ${summary.total} | ${summary.compliant} | ${summary.nonCompliant} | ${summary.weightedScore}% |`,
    ),
    '',
    '## 3. Détail des contrôles',
    '',
    '| Code | Référentiel | Criticité | Cibles OS | Statut | Titre |',
    '| --- | --- | --- | --- | --- | --- |',
    ...rules.map((r) => {
      const osList = r.osTargets.map((id) => OS_TARGET_MAP[id]?.shortLabel ?? id).join(', ');
      return `| ${r.code} | ${fwMap.get(r.frameworkId) ?? '—'} | ${CRITICALITY_META[r.criticality].label} | ${osList} | ${getStatusLabel(r)} | ${r.title} |`;
    }),
    '',
    '## 4. Journal d’audit (chaîne SHA-256)',
    '',
    `Entrées enregistrées : ${logs.length}`,
    '',
    ...logs.slice(-20).map(
      (l) =>
        `- **#${l.index}** \`${l.timestamp}\` · ${l.target} · **${l.ruleCode}** (${l.result}) — ${l.action} · hash \`${l.entryHash.slice(0, 12)}…\``,
    ),
  ];

  return lines.join('\n');
}

export function exportAuditCsv(frameworks: SecurityFramework[], rules: SecurityRule[]): string {
  const fwMap = new Map(frameworks.map((f) => [f.id, f.code]));
  const escape = (v: string) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const headers = [
    'Code',
    'Référentiel',
    'Titre',
    'Catégorie',
    'Criticité',
    'Cibles OS',
    'Statut',
    'Échéance Dérogation',
    'Justification Dérogation',
    'Commande Application',
    'Commande Vérification',
    'Commande Rollback',
  ];

  const rows = rules.map((r) =>
    [
      r.code,
      fwMap.get(r.frameworkId) ?? '',
      r.title,
      r.category,
      CRITICALITY_META[r.criticality].label,
      r.osTargets.map((id) => OS_TARGET_MAP[id]?.label ?? id).join(' | '),
      getStatusLabel(r),
      r.waiver?.expiresAt ?? '',
      r.waiver?.reason ?? '',
      r.applyCommand,
      r.verifyCommand,
      r.rollbackCommand,
    ]
      .map(escape)
      .join(','),
  );

  return '\uFEFF' + [headers.map(escape).join(','), ...rows].join('\n');
}

export function exportAuditHtmlReport(
  frameworks: SecurityFramework[],
  rules: SecurityRule[],
  logs: AuditLogEntry[],
): string {
  const global = evaluateCompliance(rules);
  const byFw = evaluateByFramework(frameworks, rules);
  const esc = (s: string) =>
    s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');

  return `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8" />
<title>Rapport d’audit Kernyxa</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; max-width: 980px; margin: 32px auto; padding: 0 24px; line-height: 1.5; }
  h1 { font-size: 24px; margin-bottom: 4px; }
  h2 { font-size: 16px; margin-top: 28px; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 24px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; }
  .kpi-val { font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .kpi-lbl { font-size: 12px; color: #475569; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }
  th, td { border-bottom: 1px solid #e2e8f0; text-align: left; padding: 7px 8px; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; }
  code { font-family: ui-monospace, monospace; font-size: 11px; }
  @media print { body { margin: 0; } }
</style>
</head>
<body>
  <h1>Rapport d’audit de durcissement — Kernyxa</h1>
  <div class="meta">Généré localement le ${esc(new Date().toLocaleString('fr-FR'))} · Stockage 100 % local · ${logs.length} entrées d’audit chaînées SHA-256</div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-val">${global.weightedScore}%</div><div class="kpi-lbl">Score global pondéré</div></div>
    <div class="kpi"><div class="kpi-val">${global.compliant} / ${global.total}</div><div class="kpi-lbl">Règles conformes</div></div>
    <div class="kpi"><div class="kpi-val">${global.criticalOpen}</div><div class="kpi-lbl">Écarts critiques ouverts</div></div>
    <div class="kpi"><div class="kpi-val">${global.expiredWaivers}</div><div class="kpi-lbl">Dérogations expirées</div></div>
  </div>
  <h2>Synthèse par référentiel</h2>
  <table>
    <thead><tr><th>Référentiel</th><th>Famille</th><th>Version</th><th>Règles</th><th>Score</th></tr></thead>
    <tbody>
      ${byFw.map(({ framework, summary }) => `<tr><td>${esc(framework.name)}</td><td>${esc(framework.family)}</td><td>${esc(framework.version)}</td><td>${summary.total}</td><td>${summary.weightedScore}%</td></tr>`).join('')}
    </tbody>
  </table>
  <h2>Contrôles de sécurité (${rules.length})</h2>
  <table>
    <thead><tr><th>Code</th><th>Criticité</th><th>Cibles OS</th><th>Statut</th><th>Intitulé</th></tr></thead>
    <tbody>
      ${rules.map((r) => `<tr><td><code>${esc(r.code)}</code></td><td>${esc(CRITICALITY_META[r.criticality].label)}</td><td>${esc(r.osTargets.map((o) => OS_TARGET_MAP[o]?.shortLabel ?? o).join(', '))}</td><td>${esc(getStatusLabel(r))}</td><td>${esc(r.title)}</td></tr>`).join('')}
    </tbody>
  </table>
</body>
</html>`;
}
