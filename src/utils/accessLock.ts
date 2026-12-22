import type { AccessLockSettings } from '../types';

const PBKDF2_ITERATIONS = 150000;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const clean = hex.trim();
  const buffer = new ArrayBuffer(clean.length / 2);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function createAccessLockHash(
  secret: string,
  saltHex?: string,
  iterations = PBKDF2_ITERATIONS,
): Promise<{ hash: string; salt: string; iterations: number }> {
  const saltBytes: Uint8Array<ArrayBuffer> = saltHex
    ? hexToBytes(saltHex)
    : crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    'PBKDF2',
    false,
    ['deriveBits'],
  );

  const derived = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    256,
  );

  return {
    hash: bytesToHex(new Uint8Array(derived)),
    salt: bytesToHex(saltBytes),
    iterations,
  };
}

export async function verifyAccessLockSecret(
  secret: string,
  settings: AccessLockSettings,
): Promise<boolean> {
  if (!settings.salt || !settings.passwordHash || !secret) return false;
  const computed = await createAccessLockHash(
    secret,
    settings.salt,
    settings.iterations || PBKDF2_ITERATIONS,
  );
  return timingSafeEqualHex(computed.hash, settings.passwordHash);
}

export function getLockoutSecondsRemaining(settings?: AccessLockSettings): number {
  if (!settings?.lockedUntil) return 0;
  const diffMs = new Date(settings.lockedUntil).getTime() - Date.now();
  return diffMs > 0 ? Math.ceil(diffMs / 1000) : 0;
}

export function evaluateNextLockout(failedAttempts: number): string | undefined {
  if (failedAttempts >= 8) {
    return new Date(Date.now() + 120 * 1000).toISOString();
  }
  if (failedAttempts >= 5) {
    return new Date(Date.now() + 30 * 1000).toISOString();
  }
  return undefined;
}
