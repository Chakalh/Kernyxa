import { CRITICALITY_META, OS_TARGETS, STATUS_META } from '../data/catalog';
import type {
  Criticality,
  OsTargetId,
  SecurityFramework,
  SecurityRule,
} from '../types';

export interface ComplianceSummary {
  total: number;
  assessed: number;
  compliant: number;
  partial: number;
  nonCompliant: number;
  waived: number;
  notAssessed: number;
  expiredWaivers: number;
  expiringSoonWaivers: number;
  criticalOpen: number;
  weightedScore: number; // 0-100 rounded
  rawPassRate: number; // 0-100 rounded
  earnedWeight: number;
  totalWeight: number;
}

export function getWaiverState(expiresAt?: string): 'active' | 'expiring_soon' | 'expired' | 'none' {
  if (!expiresAt) return 'none';
  const now = new Date();
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const expDate = new Date(expiresAt);
  if (Number.isNaN(expDate.getTime())) return 'none';
  const expUtc = Date.UTC(expDate.getUTCFullYear(), expDate.getUTCMonth(), expDate.getUTCDate());
  const diffDays = Math.ceil((expUtc - todayUtc) / (1000 * 60 * 60 * 24));
  if (diffDays < 0) return 'expired';
  if (diffDays <= 14) return 'expiring_soon';
  return 'active';
}

export function daysUntilExpiry(expiresAt: string): number {
  const now = new Date();
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const expDate = new Date(expiresAt);
  const expUtc = Date.UTC(expDate.getUTCFullYear(), expDate.getUTCMonth(), expDate.getUTCDate());
  return Math.ceil((expUtc - todayUtc) / (1000 * 60 * 60 * 24));
}

/**
 * Evaluates weighted global compliance:
 * - Weights: Critique=4, Élevé=3, Moyen=2, Faible=1
 * - Conforme=1.0, Partiel=0.5, Non conforme=0.0
 * - Dérogation active: exclue du dénominateur (acceptation de risque documentée)
 * - Dérogation expirée: redevient un écart bloquant (score=0) jusqu'à revue !
 * - Non évalué: exclu du dénominateur pondéré mais comptabilisé dans la couverture.
 */
export function evaluateCompliance(rules: SecurityRule[]): ComplianceSummary {
  let compliant = 0;
  let partial = 0;
  let nonCompliant = 0;
  let waived = 0;
  let notAssessed = 0;
  let expiredWaivers = 0;
  let expiringSoonWaivers = 0;
  let criticalOpen = 0;
  let earnedWeight = 0;
  let totalWeight = 0;

  for (const rule of rules) {
    const weight = CRITICALITY_META[rule.criticality].weight;
    if (rule.status === 'compliant') {
      compliant += 1;
      earnedWeight += weight * 1;
      totalWeight += weight;
    } else if (rule.status === 'partial') {
      partial += 1;
      earnedWeight += weight * 0.5;
      totalWeight += weight;
      if (rule.criticality === 'critical') criticalOpen += 1;
    } else if (rule.status === 'non_compliant') {
      nonCompliant += 1;
      totalWeight += weight;
      if (rule.criticality === 'critical') criticalOpen += 1;
    } else if (rule.status === 'waived') {
      waived += 1;
      const wState = getWaiverState(rule.waiver?.expiresAt);
      if (wState === 'expired') {
        expiredWaivers += 1;
        // Expired waiver counts as non-compliant penalty until renewed
        totalWeight += weight;
        if (rule.criticality === 'critical') criticalOpen += 1;
      } else if (wState === 'expiring_soon') {
        expiringSoonWaivers += 1;
      }
    } else {
      notAssessed += 1;
    }
  }

  const assessed = compliant + partial + nonCompliant + waived;
  const weightedScore = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 0;
  const rawDenom = compliant + partial + nonCompliant;
  const rawPassRate = rawDenom > 0 ? Math.round((compliant / rawDenom) * 100) : 0;

  return {
    total: rules.length,
    assessed,
    compliant,
    partial,
    nonCompliant,
    waived,
    notAssessed,
    expiredWaivers,
    expiringSoonWaivers,
    criticalOpen,
    weightedScore,
    rawPassRate,
    earnedWeight,
    totalWeight,
  };
}

export function evaluateByOsTarget(rules: SecurityRule[]) {
  return OS_TARGETS.map((os) => {
    const scoped = rules.filter((r) => r.osTargets.includes(os.id));
    return {
      os,
      summary: evaluateCompliance(scoped),
    };
  });
}

export function evaluateByFramework(
  frameworks: SecurityFramework[],
  rules: SecurityRule[],
) {
  return frameworks.map((fw) => {
    const scoped = rules.filter((r) => r.frameworkId === fw.id);
    return {
      framework: fw,
      summary: evaluateCompliance(scoped),
    };
  });
}

export function evaluateByCriticality(rules: SecurityRule[]) {
  const levels: Criticality[] = ['critical', 'high', 'medium', 'low'];
  return levels.map((level) => {
    const scoped = rules.filter((r) => r.criticality === level);
    return {
      level,
      meta: CRITICALITY_META[level],
      summary: evaluateCompliance(scoped),
    };
  });
}

export function getRulesForOsTarget(rules: SecurityRule[], target: OsTargetId): SecurityRule[] {
  return rules.filter((r) => r.osTargets.includes(target));
}

export function getStatusLabel(rule: SecurityRule): string {
  if (rule.status === 'waived' && getWaiverState(rule.waiver?.expiresAt) === 'expired') {
    return 'Dérogation expirée';
  }
  return STATUS_META[rule.status].label;
}
