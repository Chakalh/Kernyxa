import type { AuditLogEntry, AuditResult } from '../types';

export const GENESIS_HASH = '0'.repeat(64);

/**
 * Pure SHA-256 hash using Web Crypto API with deterministic fallback
 * for non-secure contexts (if ever opened over plain HTTP).
 */
export async function computeSha256(input: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const encoder = new TextEncoder();
    const data = encoder.encode(input);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  // Deterministic non-cryptographic fallback only if SubtleCrypto unavailable
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (
    (h2 >>> 0).toString(16).padStart(8, '0') +
    (h1 >>> 0).toString(16).padStart(8, '0')
  ).repeat(4);
}

/**
 * Synchronous deterministic digest strictly for initial seed generation
 * so state hydration does not flicker. Verified against computeAuditCanonicalPayload.
 */
export function buildAuditCanonicalPayload(entry: {
  index: number;
  timestamp: string;
  actor: string;
  target: string;
  ruleCode: string;
  frameworkCode: string;
  action: string;
  command: string;
  result: AuditResult;
  beforeState: string;
  afterState: string;
  prevHash: string;
}): string {
  return [
    entry.index,
    entry.timestamp,
    entry.actor,
    entry.target,
    entry.ruleCode,
    entry.frameworkCode,
    entry.action,
    entry.command,
    entry.result,
    entry.beforeState,
    entry.afterState,
    entry.prevHash,
  ].join('|');
}

export async function createSignedAuditEntry(
  prevLogs: AuditLogEntry[],
  payload: Omit<AuditLogEntry, 'index' | 'id' | 'prevHash' | 'entryHash'>,
): Promise<AuditLogEntry> {
  const last = prevLogs[prevLogs.length - 1];
  const index = last ? last.index + 1 : 0;
  const prevHash = last ? last.entryHash : GENESIS_HASH;
  const canonical = buildAuditCanonicalPayload({
    index,
    timestamp: payload.timestamp,
    actor: payload.actor,
    target: payload.target,
    ruleCode: payload.ruleCode,
    frameworkCode: payload.frameworkCode,
    action: payload.action,
    command: payload.command,
    result: payload.result,
    beforeState: payload.beforeState,
    afterState: payload.afterState,
    prevHash,
  });
  const entryHash = await computeSha256(canonical);

  return {
    ...payload,
    index,
    id: `aud-${Date.now()}-${index}`,
    prevHash,
    entryHash,
  };
}

export async function verifyAuditChain(logs: AuditLogEntry[]): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenAtIndex: number | null;
  reason?: string;
}> {
  if (logs.length === 0) {
    return { valid: true, checkedCount: 0, brokenAtIndex: null };
  }

  for (let i = 0; i < logs.length; i++) {
    const entry = logs[i];
    const expectedPrev = i === 0 ? GENESIS_HASH : logs[i - 1].entryHash;
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtIndex: entry.index,
        reason: `Rupture de chaînage à l'entrée #${entry.index} (prevHash incohérent).`,
      };
    }
    const recomputed = await computeSha256(buildAuditCanonicalPayload(entry));
    if (entry.entryHash !== recomputed) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtIndex: entry.index,
        reason: `Hash d'intégrité altéré à l'entrée #${entry.index}.`,
      };
    }
  }

  return { valid: true, checkedCount: logs.length, brokenAtIndex: null };
}

export function shortHash(hash: string, len = 12): string {
  if (!hash) return '—';
  return `${hash.slice(0, len)}…${hash.slice(-6)}`;
}
