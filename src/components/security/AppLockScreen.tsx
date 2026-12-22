import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Lock, Shield } from 'lucide-react';
import type { AccessLockSettings } from '../../types';
import { getLockoutSecondsRemaining } from '../../utils/accessLock';

interface AppLockScreenProps {
  accessLock: AccessLockSettings;
  operatorName: string;
  onUnlock: (secret: string) => Promise<{ ok: boolean; error?: string }>;
}

export const AppLockScreen: React.FC<AppLockScreenProps> = ({
  accessLock,
  operatorName,
  onUnlock,
}) => {
  const [secret, setSecret] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cooldownSec, setCooldownSec] = useState(() =>
    getLockoutSecondsRemaining(accessLock),
  );
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setCooldownSec(getLockoutSecondsRemaining(accessLock));
  }, [accessLock]);

  useEffect(() => {
    if (cooldownSec <= 0) {
      inputRef.current?.focus();
      return;
    }
    const timer = window.setInterval(() => {
      const remaining = getLockoutSecondsRemaining(accessLock);
      setCooldownSec(remaining);
      if (remaining <= 0) {
        window.clearInterval(timer);
      }
    }, 500);
    return () => window.clearInterval(timer);
  }, [cooldownSec, accessLock]);

  useEffect(() => {
    if (cooldownSec <= 0) {
      inputRef.current?.focus();
    }
  }, [cooldownSec]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || cooldownSec > 0) return;
    if (!secret) {
      setError('Veuillez saisir votre phrase secrète.');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const result = await onUnlock(secret);
      if (!result.ok) {
        setError(result.error ?? 'Phrase secrète incorrecte.');
        setSecret('');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const isLockedOut = cooldownSec > 0;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#f6f8fb] p-4 dark:bg-[#0b0f14]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-lock-title"
      aria-describedby="app-lock-description"
    >
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-7 shadow-xl dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-600/10 text-blue-600 dark:bg-blue-500/15 dark:text-blue-400">
            <Shield className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <h1
              id="app-lock-title"
              className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100"
            >
              Kernyxa verrouillé
            </h1>
            <p
              id="app-lock-description"
              className="text-xs text-slate-500 dark:text-slate-400"
            >
              Session locale protégée · {operatorName}
            </p>
          </div>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-6 space-y-4">
          <div className="space-y-1.5">
            <label
              htmlFor="unlock-passphrase"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Phrase secrète / code d’accès
            </label>
            <input
              ref={inputRef}
              id="unlock-passphrase"
              type="password"
              autoComplete="current-password"
              spellCheck={false}
              disabled={isLockedOut || submitting}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Saisissez votre phrase secrète"
              aria-invalid={error ? 'true' : undefined}
              aria-describedby={error || isLockedOut ? 'unlock-feedback' : undefined}
              className="w-full rounded-md border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none focus:ring-2 focus:ring-blue-600/20 disabled:cursor-not-allowed disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-blue-500"
            />
          </div>

          {(isLockedOut || error) && (
            <div
              id="unlock-feedback"
              role="alert"
              aria-live="assertive"
              className="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-700 dark:text-red-300"
            >
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>
                {isLockedOut
                  ? `Trop de tentatives infructueuses. Réessayez dans ${cooldownSec} s.`
                  : error}
              </span>
            </div>
          )}

          <button
            type="submit"
            disabled={isLockedOut || submitting || secret.length === 0}
            className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 dark:focus:ring-offset-[#111720]"
          >
            <Lock className="h-4 w-4" aria-hidden="true" />
            {submitting
              ? 'Vérification…'
              : isLockedOut
                ? `Verrouillé (${cooldownSec} s)`
                : 'Déverrouiller'}
          </button>
        </form>

        <p className="mt-5 text-center text-[11px] text-slate-500 dark:text-slate-400">
          Empreinte PBKDF2-SHA256 vérifiée localement dans votre navigateur. Aucune donnée n’est envoyée en ligne.
        </p>
      </div>
    </div>
  );
};
