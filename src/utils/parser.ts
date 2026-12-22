import { dump, JSON_SCHEMA, load } from 'js-yaml';
import { OS_TARGETS, RULE_CATEGORIES } from '../data/catalog';
import type {
  ComplianceStatus,
  Criticality,
  FrameworkFamily,
  OsTargetId,
  ParsedImportResult,
  RuleCategory,
  SecurityFramework,
  SecurityRule,
  ValidationIssue,
} from '../types';

const VALID_OS_IDS = new Set<string>(OS_TARGETS.map((o) => o.id));
const VALID_FAMILIES = new Set<FrameworkFamily>(['CIS', 'ANSSI', 'NIST', 'DISA_STIG', 'CUSTOM']);
const VALID_CRITICALITIES = new Set<Criticality>(['critical', 'high', 'medium', 'low']);
const VALID_STATUSES = new Set<ComplianceStatus>([
  'compliant',
  'non_compliant',
  'partial',
  'waived',
  'not_assessed',
]);

function normalizeCriticality(val: unknown): Criticality | null {
  if (typeof val !== 'string') return null;
  const s = val.trim().toLowerCase();
  if (s === 'critical' || s === 'critique') return 'critical';
  if (s === 'high' || s === 'elevated' || s === 'élevé' || s === 'eleve') return 'high';
  if (s === 'medium' || s === 'moyen' || s === 'moderate') return 'medium';
  if (s === 'low' || s === 'faible') return 'low';
  return VALID_CRITICALITIES.has(s as Criticality) ? (s as Criticality) : null;
}

function normalizeStatus(val: unknown): ComplianceStatus {
  if (typeof val !== 'string') return 'not_assessed';
  const s = val.trim().toLowerCase();
  if (s === 'compliant' || s === 'conforme' || s === 'pass') return 'compliant';
  if (s === 'non_compliant' || s === 'non conforme' || s === 'fail' || s === 'ecart') {
    return 'non_compliant';
  }
  if (s === 'partial' || s === 'partiel') return 'partial';
  if (s === 'waived' || s === 'derogation' || s === 'dérogation') return 'waived';
  return VALID_STATUSES.has(s as ComplianceStatus) ? (s as ComplianceStatus) : 'not_assessed';
}

function normalizeFamily(val: unknown): FrameworkFamily {
  if (typeof val !== 'string') return 'CUSTOM';
  const s = val.trim().toUpperCase().replace(/[\s-]+/g, '_');
  if (s.includes('CIS')) return 'CIS';
  if (s.includes('ANSSI')) return 'ANSSI';
  if (s.includes('NIST')) return 'NIST';
  if (s.includes('STIG') || s.includes('DISA')) return 'DISA_STIG';
  return VALID_FAMILIES.has(s as FrameworkFamily) ? (s as FrameworkFamily) : 'CUSTOM';
}

function normalizeOsTargets(raw: unknown, fallback: OsTargetId[]): OsTargetId[] {
  if (!Array.isArray(raw) || raw.length === 0) return [...fallback];
  const matched = new Set<OsTargetId>();
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const s = item.trim().toLowerCase();
    if (VALID_OS_IDS.has(s)) {
      matched.add(s as OsTargetId);
      continue;
    }
    if (s.includes('ubuntu') || s.includes('debian')) matched.add('linux-debian');
    else if (s.includes('rhel') || s.includes('rocky') || s.includes('alma') || s.includes('centos'))
      matched.add('linux-rhel');
    else if (s.includes('arch')) matched.add('linux-arch');
    else if (s.includes('server') && s.includes('win')) matched.add('windows-server');
    else if (s.includes('win')) matched.add('windows-client');
    else if (s.includes('mac') || s.includes('darwin')) matched.add('macos');
    else if (
      s.includes('android') ||
      s.includes('aosp') ||
      s.includes('pixel') ||
      s.includes('graphene') ||
      s.includes('adb')
    )
      matched.add('android');
    else if (
      s.includes('ios') ||
      s.includes('ipados') ||
      s.includes('iphone') ||
      s.includes('ipad') ||
      s.includes('mobileconfig')
    )
      matched.add('ios');
    else if (s.includes('docker') || s.includes('container') || s.includes('conteneur') || s.includes('k8s'))
      matched.add('containers');
  }
  return matched.size > 0 ? Array.from(matched) : [...fallback];
}

function normalizeCategory(val: unknown): RuleCategory {
  if (typeof val !== 'string') return 'Politique système';
  const exact = RULE_CATEGORIES.find((c) => c.toLowerCase() === val.trim().toLowerCase());
  if (exact) return exact;
  const s = val.toLowerCase();
  if (s.includes('ssh') || s.includes('accès') || s.includes('access')) return 'Accès & SSH';
  if (s.includes('sysctl') || s.includes('kernel') || s.includes('noyau')) return 'Noyau & sysctl';
  if (s.includes('fire') || s.includes('pare') || s.includes('réseau') || s.includes('network'))
    return 'Pare-feu & Réseau';
  if (s.includes('compte') || s.includes('auth') || s.includes('pam') || s.includes('user'))
    return 'Comptes & Authentification';
  if (s.includes('audit') || s.includes('log') || s.includes('journal'))
    return 'Audit & Journalisation';
  if (s.includes('chiffr') || s.includes('disk') || s.includes('file') || s.includes('fs'))
    return 'Système de fichiers & Chiffrement';
  if (s.includes('docker') || s.includes('conteneur') || s.includes('service'))
    return 'Services & Conteneurs';
  return 'Politique système';
}

export function detectFormat(rawText: string, fileName?: string): 'json' | 'yaml' {
  if (fileName) {
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.json')) return 'json';
    if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml';
  }
  const trimmed = rawText.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
  return 'yaml';
}

export function parseFrameworkImport(
  rawText: string,
  options: {
    fileName?: string;
    targetFrameworkId: string;
    defaultOsTargets: OsTargetId[];
    existingCodes: Set<string>;
  },
): ParsedImportResult {
  const format = detectFormat(rawText, options.fileName);
  const issues: ValidationIssue[] = [];
  const rules: SecurityRule[] = [];
  const duplicateCodes: string[] = [];

  if (!rawText.trim()) {
    return {
      format,
      rules: [],
      duplicateCodes: [],
      issues: [{ level: 'error', path: 'racine', message: 'Le contenu importé est vide.' }],
    };
  }

  let parsed: unknown;
  try {
    if (format === 'json') {
      parsed = JSON.parse(rawText);
    } else {
      parsed = load(rawText, { schema: JSON_SCHEMA });
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Erreur de syntaxe inconnue';
    return {
      format,
      rules: [],
      duplicateCodes: [],
      issues: [
        {
          level: 'error',
          path: format.toUpperCase(),
          message: `Syntaxe ${format.toUpperCase()} invalide : ${message}`,
        },
      ],
    };
  }

  if (!parsed || typeof parsed !== 'object') {
    return {
      format,
      rules: [],
      duplicateCodes: [],
      issues: [
        {
          level: 'error',
          path: 'racine',
          message: 'La structure attendue doit être un objet contenant "rules" (ou un tableau de règles).',
        },
      ],
    };
  }

  let frameworkMeta: Partial<SecurityFramework> | undefined;
  let rawRules: unknown[] = [];

  if (Array.isArray(parsed)) {
    rawRules = parsed;
  } else {
    const obj = parsed as Record<string, unknown>;
    if (obj.framework && typeof obj.framework === 'object' && !Array.isArray(obj.framework)) {
      const fm = obj.framework as Record<string, unknown>;
      frameworkMeta = {
        code: typeof fm.code === 'string' && fm.code.trim() ? fm.code.trim() : undefined,
        name: typeof fm.name === 'string' && fm.name.trim() ? fm.name.trim() : undefined,
        family: normalizeFamily(fm.family),
        version: typeof fm.version === 'string' ? fm.version.trim() : '1.0',
        publisher: typeof fm.publisher === 'string' ? fm.publisher.trim() : 'Import local',
        description: typeof fm.description === 'string' ? fm.description.trim() : '',
        defaultOsTargets: normalizeOsTargets(fm.defaultOsTargets ?? fm.osTargets, options.defaultOsTargets),
        sourceFormat: format,
      };
    }

    if (Array.isArray(obj.rules)) {
      rawRules = obj.rules;
    } else if (Array.isArray(obj.controls)) {
      rawRules = obj.controls;
    } else {
      issues.push({
        level: 'error',
        path: 'rules',
        message: 'Champ "rules" (ou "controls") manquant ou non tabulaire.',
      });
      return { format, frameworkMeta, rules: [], duplicateCodes: [], issues };
    }
  }

  const effectiveDefaultOs = frameworkMeta?.defaultOsTargets ?? options.defaultOsTargets;
  const seenInBatch = new Set<string>();

  rawRules.forEach((item, idx) => {
    const path = `rules[${idx}]`;
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      issues.push({ level: 'error', path, message: 'Chaque règle doit être un objet structuré.' });
      return;
    }
    const r = item as Record<string, unknown>;
    const code = String(r.code ?? r.id ?? '').trim();
    const title = String(r.title ?? r.name ?? '').trim();

    if (!code) {
      issues.push({ level: 'error', path: `${path}.code`, message: 'Identifiant "code" obligatoire manquant.' });
      return;
    }
    if (!title) {
      issues.push({ level: 'error', path: `${path}.title`, message: `Titre manquant pour la règle ${code}.` });
      return;
    }

    if (seenInBatch.has(code.toLowerCase())) {
      issues.push({ level: 'warning', path: `${path}.code`, message: `Doublon interne ignoré : ${code}.` });
      return;
    }
    seenInBatch.add(code.toLowerCase());

    if (options.existingCodes.has(code.toLowerCase())) {
      duplicateCodes.push(code);
      issues.push({
        level: 'warning',
        path: `${path}.code`,
        message: `La règle ${code} existe déjà dans le référentiel local.`,
      });
    }

    const crit = normalizeCriticality(r.criticality ?? r.severity);
    if (!crit) {
      issues.push({
        level: 'warning',
        path: `${path}.criticality`,
        message: `Criticité absente ou non reconnue pour ${code}, valeur "medium" appliquée.`,
      });
    }

    const osTargets = normalizeOsTargets(r.osTargets ?? r.targets ?? r.os, effectiveDefaultOs);
    if (!Array.isArray(r.osTargets) && !Array.isArray(r.targets) && !Array.isArray(r.os)) {
      issues.push({
        level: 'warning',
        path: `${path}.osTargets`,
        message: `Aucune cible OS précisée pour ${code}, cible(s) par défaut associée(s).`,
      });
    }

    const rule: SecurityRule = {
      id: `imp-${code.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${Date.now().toString(36)}-${idx}`,
      code,
      frameworkId: options.targetFrameworkId,
      title,
      category: normalizeCategory(r.category),
      criticality: crit ?? 'medium',
      osTargets,
      description: String(r.description ?? title).trim(),
      riskDescription: String(r.riskDescription ?? r.risk ?? 'Risque non précisé à l’import.').trim(),
      potentialImpact: String(r.potentialImpact ?? r.impact ?? 'Tester en environnement de pré-production avant déploiement.').trim(),
      applyCommand: String(r.applyCommand ?? r.remediation ?? '# À compléter').trim(),
      verifyCommand: String(r.verifyCommand ?? r.check ?? '# À compléter').trim(),
      rollbackCommand: String(r.rollbackCommand ?? r.rollback ?? '# À définir manuellement').trim(),
      expectedValue: r.expectedValue ? String(r.expectedValue) : undefined,
      configPath: r.configPath ? String(r.configPath) : undefined,
      status: normalizeStatus(r.status),
      lastCheckedAt: r.status ? new Date().toISOString() : undefined,
      references: Array.isArray(r.references) ? r.references.map(String) : undefined,
      destructive: Boolean(r.destructive),
      requiresReboot: Boolean(r.requiresReboot),
    };

    rules.push(rule);
  });

  return { format, frameworkMeta, rules, duplicateCodes, issues };
}

export function serializeFrameworkExport(
  framework: SecurityFramework | null,
  rules: SecurityRule[],
  format: 'json' | 'yaml',
): string {
  const payload = {
    exportedAt: new Date().toISOString(),
    generator: 'Kernyxa (local, hors-ligne)',
    ...(framework
      ? {
          framework: {
            code: framework.code,
            name: framework.name,
            family: framework.family,
            version: framework.version,
            publisher: framework.publisher,
            description: framework.description,
            defaultOsTargets: framework.defaultOsTargets,
          },
        }
      : {}),
    rules: rules.map((r) => ({
      code: r.code,
      title: r.title,
      category: r.category,
      criticality: r.criticality,
      osTargets: r.osTargets,
      status: r.status,
      description: r.description,
      riskDescription: r.riskDescription,
      potentialImpact: r.potentialImpact,
      applyCommand: r.applyCommand,
      verifyCommand: r.verifyCommand,
      rollbackCommand: r.rollbackCommand,
      expectedValue: r.expectedValue,
      configPath: r.configPath,
      references: r.references,
      ...(r.waiver ? { waiver: r.waiver } : {}),
    })),
  };

  if (format === 'json') {
    return JSON.stringify(payload, null, 2);
  }
  return dump(payload, { lineWidth: 110, noRefs: true });
}

export function triggerFileDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
