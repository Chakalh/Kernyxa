import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  FileCheck2,
  Keyboard,
  LayoutDashboard,
  Lock,
  Menu,
  Moon,
  Network,
  PlayCircle,
  ScanSearch,
  ScrollText,
  Settings,
  Shield,
  Sun,
  Terminal,
  X,
} from 'lucide-react';
import { AuditView } from './components/audit/AuditView';
import { DashboardView } from './components/dashboard/DashboardView';
import {
  ExecutionView,
  type ExecutionRecordPayload,
} from './components/execution/ExecutionView';
import { FrameworksView } from './components/frameworks/FrameworksView';
import { InstallModal } from './components/install/InstallModal';
import { DnsPortsView } from './components/network/DnsPortsView';
import { SystemScanView } from './components/scan/SystemScanView';
import { ScriptsView } from './components/scripts/ScriptsView';
import { AppLockScreen } from './components/security/AppLockScreen';
import { SettingsView } from './components/settings/SettingsView';
import { OS_TARGET_MAP } from './data/catalog';
import { DEFAULT_NETWORK_POLICY } from './data/networkPolicies';
import { useOnlineStatus } from './hooks/useOnlineStatus';
import { usePWAInstall } from './hooks/usePWAInstall';
import type { SystemScanReport } from './utils/systemScanner';
import type { NetworkTargetOs } from './utils/networkScriptGenerator';
import type {
  AppSettings,
  AppState,
  AuditResult,
  ComplianceStatus,
  ManagedHost,
  NavSection,
  NetworkPortPolicy,
  OsTargetId,
  SecurityFramework,
  SecurityRule,
  SnapshotEntry,
  WaiverInfo,
} from './types';
import {
  evaluateNextLockout,
  getLockoutSecondsRemaining,
  verifyAccessLockSecret,
} from './utils/accessLock';
import { evaluateCompliance } from './utils/compliance';
import { createSignedAuditEntry } from './utils/crypto';
import {
  buildFreshSeedState,
  loadStoredState,
  saveStoredState,
} from './utils/storage';

const NAV_ITEMS: { id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'frameworks', label: 'Référentiels', icon: FileCheck2 },
  { id: 'dashboard', label: 'Tableau de bord', icon: LayoutDashboard },
  { id: 'scan', label: 'Analyse locale', icon: ScanSearch },
  { id: 'network', label: 'DNS & Ports', icon: Network },
  { id: 'scripts', label: 'Scripts', icon: Terminal },
  { id: 'execution', label: 'Exécution', icon: PlayCircle },
  { id: 'audit', label: 'Audit & rapports', icon: ScrollText },
  { id: 'settings', label: 'Paramètres', icon: Settings },
];

export default function App() {
  const [state, setState] = useState<AppState | null>(null);
  const [section, setSection] = useState<NavSection>('frameworks');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [preselectedExecRuleId, setPreselectedExecRuleId] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [installModalOpen, setInstallModalOpen] = useState(false);
  const [isLocked, setIsLocked] = useState(false);
  const stateRef = useRef<AppState | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const isOnline = useOnlineStatus();
  const {
    isInstallable: isPWAInstallable,
    isInstalled: isPWAInstalled,
    isIOS,
    platform: detectedPlatform,
    install: triggerPWAInstall,
  } = usePWAInstall();

  const showToast = useCallback((message: string) => {
    setToast(message);
    window.clearTimeout((showToast as unknown as { t?: number }).t);
    (showToast as unknown as { t?: number }).t = window.setTimeout(() => {
      setToast(null);
    }, 3200);
  }, []);

  // Hydrate state from localStorage or build SHA-256 signed seed dataset
  useEffect(() => {
    let active = true;
    const existing = loadStoredState();
    if (existing) {
      setState(existing);
      if (existing.settings.accessLock?.enabled) {
        setIsLocked(true);
      }
    } else {
      void buildFreshSeedState().then((fresh) => {
        if (active) setState(fresh);
      });
    }
    return () => {
      active = false;
    };
  }, []);

  // Persist to localStorage & sync dark class on <html>
  useEffect(() => {
    stateRef.current = state;
    if (!state) return;
    saveStoredState(state);
    const root = document.documentElement;
    if (state.settings.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [state]);

  // Global keyboard shortcuts (disabled while locked)
  const lockEnabled = Boolean(state?.settings.accessLock?.enabled);
  const lockedActive = isLocked && lockEnabled;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (lockedActive) return;

      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSection('frameworks');
        setTimeout(() => searchInputRef.current?.focus(), 40);
        return;
      }

      if (e.key === 'Escape') {
        setShortcutsOpen(false);
        setInstallModalOpen(false);
        setMobileNavOpen(false);
        return;
      }

      if (inInput) return;

      if (e.key === '?') {
        setShortcutsOpen((v) => !v);
      } else if (e.key === '1') setSection('frameworks');
      else if (e.key === '2') setSection('dashboard');
      else if (e.key === '3') setSection('scan');
      else if (e.key === '4') setSection('network');
      else if (e.key === '5') setSection('scripts');
      else if (e.key === '6') setSection('execution');
      else if (e.key === '7') setSection('audit');
      else if (e.key === '8') setSection('settings');
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [lockedActive]);

  const appendAudit = useCallback(
    async (
      current: AppState,
      entry: Omit<AppState['auditLogs'][number], 'index' | 'id' | 'prevHash' | 'entryHash'>,
    ) => {
      const signed = await createSignedAuditEntry(current.auditLogs, entry);
      return [...current.auditLogs, signed];
    },
    [],
  );

  const handleAuditSecurityEvent = useCallback(
    async (action: string, result: AuditResult, detail = '') => {
      const current = stateRef.current;
      if (!current) return;
      const signed = await createSignedAuditEntry(current.auditLogs, {
        timestamp: new Date().toISOString(),
        actor: current.settings.operatorName,
        target: 'Interface locale Kernyxa',
        ruleCode: 'ACCESS-LOCK',
        frameworkCode: 'SEC',
        action,
        command: 'access-lock event',
        stdout: detail,
        stderr: '',
        result,
        beforeState: lockedActive ? 'verrouillé' : 'déverrouillé',
        afterState:
          action.toLowerCase().includes('verrouillage manuel') ||
          action.toLowerCase().includes('automatique')
            ? 'verrouillé'
            : 'inchangé',
      });
      setState((latest) =>
        latest ? { ...latest, auditLogs: [...latest.auditLogs, signed] } : latest,
      );
    },
    [lockedActive],
  );

  const handleLockNow = useCallback(
    (reason = 'Verrouillage manuel de la session locale') => {
      const current = stateRef.current;
      if (!current?.settings.accessLock?.enabled) return;
      setShortcutsOpen(false);
      setInstallModalOpen(false);
      setMobileNavOpen(false);
      setIsLocked(true);
      void createSignedAuditEntry(current.auditLogs, {
        timestamp: new Date().toISOString(),
        actor: current.settings.operatorName,
        target: 'Interface locale Kernyxa',
        ruleCode: 'ACCESS-LOCK',
        frameworkCode: 'SEC',
        action: reason,
        command: 'access-lock lock',
        stdout: '',
        stderr: '',
        result: 'config_change',
        beforeState: 'déverrouillé',
        afterState: 'verrouillé',
      }).then((signed) => {
        setState((latest) =>
          latest ? { ...latest, auditLogs: [...latest.auditLogs, signed] } : latest,
        );
      });
    },
    [],
  );

  // Idle auto-lock timer
  const autoLockMinutes = state?.settings.accessLock?.autoLockMinutes ?? 0;
  useEffect(() => {
    if (!lockEnabled || lockedActive || autoLockMinutes <= 0) return;

    let timer: number | undefined;
    const resetTimer = () => {
      if (timer) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        handleLockNow(`Verrouillage automatique après ${autoLockMinutes} min d’inactivité`);
      }, autoLockMinutes * 60 * 1000);
    };

    const events: (keyof WindowEventMap)[] = [
      'pointerdown',
      'keydown',
      'mousemove',
      'touchstart',
    ];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    resetTimer();

    return () => {
      if (timer) window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [autoLockMinutes, handleLockNow, lockEnabled, lockedActive]);

  // Lock immediately when tab/window is hidden
  const lockOnHidden = Boolean(state?.settings.accessLock?.lockOnHidden);
  useEffect(() => {
    if (!lockEnabled || !lockOnHidden || lockedActive) return;

    const onVisibilityChange = () => {
      if (document.hidden) {
        handleLockNow('Verrouillage automatique lors du masquage de la fenêtre');
      }
    };

    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => document.removeEventListener('visibilitychange', onVisibilityChange);
  }, [handleLockNow, lockEnabled, lockOnHidden, lockedActive]);

  const handleUnlockAttempt = useCallback(
    async (secret: string): Promise<{ ok: boolean; error?: string }> => {
      if (!state?.settings.accessLock?.enabled) return { ok: true };
      const currentLock = state.settings.accessLock;

      const remaining = getLockoutSecondsRemaining(currentLock);
      if (remaining > 0) {
        return {
          ok: false,
          error: `Session temporairement bloquée (${remaining} s restantes).`,
        };
      }

      const valid = await verifyAccessLockSecret(secret, currentLock);
      if (valid) {
        const nextLock = {
          ...currentLock,
          failedAttempts: 0,
          lockedUntil: undefined,
        };
        const logs = await appendAudit(state, {
          timestamp: new Date().toISOString(),
          actor: state.settings.operatorName,
          target: 'Interface locale Kernyxa',
          ruleCode: 'ACCESS-LOCK',
          frameworkCode: 'SEC',
          action: 'Déverrouillage local réussi',
          command: 'access-lock unlock',
          stdout: '',
          stderr: '',
          result: 'compliant',
          beforeState: 'verrouillé',
          afterState: 'déverrouillé',
        });
        setState({
          ...state,
          settings: { ...state.settings, accessLock: nextLock },
          auditLogs: logs,
        });
        setIsLocked(false);
        return { ok: true };
      }

      const nextFailed = (currentLock.failedAttempts ?? 0) + 1;
      const lockedUntil = evaluateNextLockout(nextFailed);
      const nextLock = {
        ...currentLock,
        failedAttempts: nextFailed,
        lockedUntil,
      };
      const logs = await appendAudit(state, {
        timestamp: new Date().toISOString(),
        actor: state.settings.operatorName,
        target: 'Interface locale Kernyxa',
        ruleCode: 'ACCESS-LOCK',
        frameworkCode: 'SEC',
        action: lockedUntil
          ? `Échec de déverrouillage (${nextFailed}) — temporisation activée`
          : `Échec de déverrouillage local (tentative ${nextFailed})`,
        command: 'access-lock unlock-failed',
        stdout: lockedUntil ? `Bloqué jusqu’à ${lockedUntil}` : '',
        stderr: '',
        result: 'failed',
        beforeState: 'verrouillé',
        afterState: 'verrouillé',
      });
      setState({
        ...state,
        settings: { ...state.settings, accessLock: nextLock },
        auditLogs: logs,
      });

      if (lockedUntil) {
        const secs = Math.ceil((new Date(lockedUntil).getTime() - Date.now()) / 1000);
        return {
          ok: false,
          error: `Trop de tentatives. Nouvel essai autorisé dans ${secs} s.`,
        };
      }
      return {
        ok: false,
        error: 'Phrase secrète incorrecte.',
      };
    },
    [appendAudit, state],
  );

  const globalSummary = useMemo(
    () => (state ? evaluateCompliance(state.rules) : null),
    [state],
  );

  const handleCommitImport = async (payload: {
    targetFrameworkId: string;
    newFramework?: SecurityFramework;
    rules: SecurityRule[];
    duplicateStrategy: 'skip' | 'replace';
    format: 'json' | 'yaml';
    fileName: string;
  }) => {
    if (!state) return;
    const frameworks = payload.newFramework
      ? [...state.frameworks, payload.newFramework]
      : state.frameworks;

    const existingByCode = new Map(state.rules.map((r) => [r.code.toLowerCase(), r]));
    const nextRules = [...state.rules];
    let addedCount = 0;
    let updatedCount = 0;

    for (const incoming of payload.rules) {
      const key = incoming.code.toLowerCase();
      if (existingByCode.has(key)) {
        if (payload.duplicateStrategy === 'replace') {
          const idx = nextRules.findIndex((r) => r.code.toLowerCase() === key);
          if (idx >= 0) {
            nextRules[idx] = { ...incoming, id: nextRules[idx].id };
            updatedCount += 1;
          }
        }
      } else {
        nextRules.push(incoming);
        addedCount += 1;
      }
    }

    const fwCode =
      payload.newFramework?.code ??
      frameworks.find((f) => f.id === payload.targetFrameworkId)?.code ??
      'IMPORT';

    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: payload.fileName,
      ruleCode: `${addedCount + updatedCount} règles`,
      frameworkCode: fwCode,
      action: `Import ${payload.format.toUpperCase()} (${addedCount} ajoutée(s), ${updatedCount} mise(s) à jour)`,
      command: `import --format ${payload.format} ${payload.fileName}`,
      stdout: `Référentiel cible : ${fwCode}`,
      stderr: '',
      result: 'import',
      beforeState: `${state.rules.length} règles`,
      afterState: `${nextRules.length} règles`,
    });

    setState({ ...state, frameworks, rules: nextRules, auditLogs: logs });
    showToast(`Import réussi : ${addedCount} ajoutée(s), ${updatedCount} mise(s) à jour.`);
  };

  const handleAddRule = async (rule: SecurityRule) => {
    if (!state) return;
    const fwCode = state.frameworks.find((f) => f.id === rule.frameworkId)?.code ?? 'CUSTOM';
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: rule.osTargets.join(', '),
      ruleCode: rule.code,
      frameworkCode: fwCode,
      action: 'Création manuelle d’une règle de sécurité',
      command: `rule create ${rule.code}`,
      stdout: rule.title,
      stderr: '',
      result: 'config_change',
      beforeState: 'absent',
      afterState: `${rule.osTargets.length} cible(s) OS`,
    });
    setState({ ...state, rules: [rule, ...state.rules], auditLogs: logs });
    showToast(`Règle ${rule.code} créée.`);
  };

  const handleDeleteRule = async (ruleId: string) => {
    if (!state) return;
    const target = state.rules.find((r) => r.id === ruleId);
    if (!target) return;
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: 'Référentiel local',
      ruleCode: target.code,
      frameworkCode: state.frameworks.find((f) => f.id === target.frameworkId)?.code ?? 'CUSTOM',
      action: 'Suppression d’une règle de sécurité',
      command: `rule delete ${target.code}`,
      stdout: target.title,
      stderr: '',
      result: 'config_change',
      beforeState: 'présent',
      afterState: 'supprimé',
    });
    setState({
      ...state,
      rules: state.rules.filter((r) => r.id !== ruleId),
      selectedScriptRuleIds: state.selectedScriptRuleIds.filter((id) => id !== ruleId),
      auditLogs: logs,
    });
    showToast(`Règle ${target.code} supprimée.`);
  };

  const handleDeleteFramework = async (frameworkId: string) => {
    if (!state) return;
    const fw = state.frameworks.find((f) => f.id === frameworkId);
    if (!fw) return;
    const remainingRules = state.rules.filter((r) => r.frameworkId !== frameworkId);
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: 'Catalogue référentiels',
      ruleCode: fw.code,
      frameworkCode: fw.code,
      action: `Suppression du référentiel importé ${fw.name}`,
      command: `framework delete ${fw.code}`,
      stdout: `${state.rules.length - remainingRules.length} règle(s) retirée(s)`,
      stderr: '',
      result: 'config_change',
      beforeState: fw.code,
      afterState: 'supprimé',
    });
    setState({
      ...state,
      frameworks: state.frameworks.filter((f) => f.id !== frameworkId),
      rules: remainingRules,
      auditLogs: logs,
    });
    showToast(`Référentiel ${fw.code} supprimé.`);
  };

  const handleToggleRuleOsTarget = async (ruleId: string, osId: OsTargetId) => {
    if (!state) return;
    const rule = state.rules.find((r) => r.id === ruleId);
    if (!rule) return;
    const exists = rule.osTargets.includes(osId);
    const nextTargets = exists
      ? rule.osTargets.filter((t) => t !== osId)
      : [...rule.osTargets, osId];
    const nextRules = state.rules.map((r) =>
      r.id === ruleId ? { ...r, osTargets: nextTargets } : r,
    );
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: OS_TARGET_MAP[osId]?.label ?? osId,
      ruleCode: rule.code,
      frameworkCode: state.frameworks.find((f) => f.id === rule.frameworkId)?.code ?? 'CUSTOM',
      action: exists
        ? `Cible OS dissociée : ${OS_TARGET_MAP[osId]?.shortLabel}`
        : `Cible OS associée : ${OS_TARGET_MAP[osId]?.shortLabel}`,
      command: `rule target ${exists ? 'remove' : 'add'} ${rule.code} ${osId}`,
      stdout: `Cibles actives : ${nextTargets.join(', ') || 'aucune'}`,
      stderr: '',
      result: 'config_change',
      beforeState: rule.osTargets.join(', ') || 'aucune',
      afterState: nextTargets.join(', ') || 'aucune',
    });
    setState({ ...state, rules: nextRules, auditLogs: logs });
  };

  const handleBulkAssignOsTarget = async (ruleIds: string[], osId: OsTargetId) => {
    if (!state || ruleIds.length === 0) return;
    const setIds = new Set(ruleIds);
    const nextRules = state.rules.map((r) =>
      setIds.has(r.id) && !r.osTargets.includes(osId)
        ? { ...r, osTargets: [...r.osTargets, osId] }
        : r,
    );
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: OS_TARGET_MAP[osId]?.label ?? osId,
      ruleCode: `${ruleIds.length} règles`,
      frameworkCode: 'MULTI',
      action: `Association OS en masse vers ${OS_TARGET_MAP[osId]?.shortLabel}`,
      command: `rule bulk-target add ${osId}`,
      stdout: `${ruleIds.length} règle(s) mise(s) à jour.`,
      stderr: '',
      result: 'config_change',
      beforeState: 'multi-cibles',
      afterState: `+ ${osId}`,
    });
    setState({ ...state, rules: nextRules, auditLogs: logs });
    showToast(`${ruleIds.length} règle(s) associée(s) à ${OS_TARGET_MAP[osId]?.shortLabel}.`);
  };

  const handleUpdateRuleStatus = async (
    ruleId: string,
    status: ComplianceStatus,
    waiver?: WaiverInfo,
  ) => {
    if (!state) return;
    const rule = state.rules.find((r) => r.id === ruleId);
    if (!rule) return;
    const nextRules = state.rules.map((r) =>
      r.id === ruleId
        ? {
            ...r,
            status,
            lastCheckedAt: new Date().toISOString(),
            waiver: status === 'waived' ? waiver ?? r.waiver : undefined,
          }
        : r,
    );
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: rule.osTargets.map((o) => OS_TARGET_MAP[o]?.shortLabel).join(', ') || 'global',
      ruleCode: rule.code,
      frameworkCode: state.frameworks.find((f) => f.id === rule.frameworkId)?.code ?? 'CUSTOM',
      action:
        status === 'waived'
          ? `Dérogation enregistrée (exp. ${waiver?.expiresAt ?? '—'})`
          : `Statut mis à jour : ${status}`,
      command: `rule status ${rule.code} ${status}`,
      stdout: waiver?.reason ?? '',
      stderr: '',
      result:
        status === 'compliant'
          ? 'compliant'
          : status === 'waived'
            ? 'waived'
            : status === 'non_compliant'
              ? 'non_compliant'
              : 'config_change',
      beforeState: rule.status,
      afterState: status,
    });
    setState({ ...state, rules: nextRules, auditLogs: logs });
    showToast(`${rule.code} mis à jour.`);
  };

  const handleBulkUpdateStatus = async (ruleIds: string[], status: ComplianceStatus) => {
    if (!state || ruleIds.length === 0) return;
    const setIds = new Set(ruleIds);
    const nextRules = state.rules.map((r) =>
      setIds.has(r.id) ? { ...r, status, lastCheckedAt: new Date().toISOString() } : r,
    );
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: 'Multi-OS',
      ruleCode: `${ruleIds.length} règles`,
      frameworkCode: 'MULTI',
      action: `Évaluation en masse : ${status}`,
      command: `rule bulk-status ${status}`,
      stdout: `${ruleIds.length} contrôle(s) évalué(s).`,
      stderr: '',
      result: status === 'compliant' ? 'compliant' : 'config_change',
      beforeState: 'mixte',
      afterState: status,
    });
    setState({ ...state, rules: nextRules, auditLogs: logs });
    showToast(`${ruleIds.length} règle(s) marquée(s) comme conformes.`);
  };

  const handleToggleScriptQueue = (ruleId: string) => {
    if (!state) return;
    const exists = state.selectedScriptRuleIds.includes(ruleId);
    const next = exists
      ? state.selectedScriptRuleIds.filter((id) => id !== ruleId)
      : [...state.selectedScriptRuleIds, ruleId];
    setState({ ...state, selectedScriptRuleIds: next });
  };

  const handleBulkAddToScriptQueue = (ruleIds: string[]) => {
    if (!state) return;
    const merged = Array.from(new Set([...state.selectedScriptRuleIds, ...ruleIds]));
    setState({ ...state, selectedScriptRuleIds: merged });
    showToast(`${ruleIds.length} règle(s) ajoutée(s) au générateur de scripts.`);
  };

  const handleRecordExecution = async (payload: ExecutionRecordPayload) => {
    if (!state) return;
    const nextSnapshots = payload.snapshot
      ? [payload.snapshot, ...state.snapshots]
      : state.snapshots;

    const failed =
      typeof payload.exitCode === 'number' && payload.exitCode !== 0;

    const nextRules =
      payload.mode === 'confirm_applied' ||
      (payload.mode === 'apply' && payload.executedLive && !failed)
        ? state.rules.map((r) =>
            r.id === payload.rule.id
              ? {
                  ...r,
                  status: 'compliant' as ComplianceStatus,
                  lastCheckedAt: new Date().toISOString(),
                  lastObservedValue: r.expectedValue ?? 'conforme',
                }
              : r,
          )
        : payload.mode === 'rollback' && payload.executedLive && !failed
          ? state.rules.map((r) =>
              r.id === payload.rule.id
                ? {
                    ...r,
                    status: 'non_compliant' as ComplianceStatus,
                    lastCheckedAt: new Date().toISOString(),
                    lastObservedValue: 'état restauré',
                  }
                : r,
            )
          : state.rules;

    const actionLabel =
      payload.mode === 'dry_run'
        ? 'Simulation (dry-run) exécutée'
        : payload.mode === 'package_export'
          ? 'Paquet d’application réelle exporté (en attente d’exécution sur cible)'
          : payload.mode === 'confirm_applied'
            ? 'Application réelle confirmée manuellement après exécution du script'
            : payload.mode === 'apply'
              ? failed
                ? `Échec de l’application réelle (code ${payload.exitCode})`
                : 'Application réelle exécutée via Tauri Rust avec snapshot'
              : failed
                ? `Échec du rollback réel (code ${payload.exitCode})`
                : 'Rollback exécuté vers l’état précédent';

    const auditResult =
      payload.mode === 'dry_run'
        ? 'dry_run'
        : payload.mode === 'package_export'
          ? 'config_change'
          : failed
            ? 'failed'
            : payload.mode === 'rollback'
              ? 'rollback'
              : 'compliant';

    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: `${payload.host.name} (${payload.host.connectionType.toUpperCase()})`,
      ruleCode: payload.rule.code,
      frameworkCode:
        state.frameworks.find((f) => f.id === payload.rule.frameworkId)?.code ?? 'CUSTOM',
      action: actionLabel,
      command:
        payload.mode === 'rollback'
          ? payload.rule.rollbackCommand
          : payload.rule.applyCommand,
      stdout: payload.stdout,
      stderr: payload.stderr ?? '',
      result: auditResult,
      beforeState: payload.rule.status,
      afterState:
        payload.mode === 'confirm_applied' ||
        (payload.mode === 'apply' && payload.executedLive && !failed)
          ? 'compliant'
          : payload.mode === 'rollback' && payload.executedLive && !failed
            ? 'non_compliant'
            : payload.rule.status,
    });

    setState({ ...state, rules: nextRules, snapshots: nextSnapshots, auditLogs: logs });
    showToast(
      payload.mode === 'dry_run'
        ? `Dry-run terminé pour ${payload.rule.code}.`
        : payload.mode === 'package_export'
          ? `Script réel téléchargé pour ${payload.rule.code}.`
          : payload.mode === 'confirm_applied'
            ? `${payload.rule.code} confirmé conforme.`
            : failed
              ? `Échec d’exécution pour ${payload.rule.code} (code ${payload.exitCode}).`
              : payload.mode === 'apply'
                ? `${payload.rule.code} appliqué en réel avec snapshot.`
                : `Rollback terminé pour ${payload.rule.code}.`,
    );
  };

  const handleRestoreSnapshot = async (snapshotId: string) => {
    if (!state) return;
    const snap = state.snapshots.find((s) => s.id === snapshotId);
    if (!snap) return;
    const nowIso = new Date().toISOString();
    const nextSnapshots = state.snapshots.map((s) =>
      s.id === snapshotId ? { ...s, restoredAt: nowIso } : s,
    );
    const logs = await appendAudit(state, {
      timestamp: nowIso,
      actor: state.settings.operatorName,
      target: `${snap.hostName} (${snap.filePath})`,
      ruleCode: snap.ruleIds.join(',') || snap.id,
      frameworkCode: 'SNAPSHOT',
      action: `Restauration du snapshot ${snap.label}`,
      command: `snapshot restore ${snap.id}`,
      stdout: `SHA-256 vérifié : ${snap.sha256}`,
      stderr: '',
      result: 'rollback',
      beforeState: 'configuration actuelle',
      afterState: `restauré (${snap.sha256.slice(0, 10)}…)`,
    });
    setState({ ...state, snapshots: nextSnapshots, auditLogs: logs });
    showToast(`Snapshot « ${snap.label} » restauré.`);
  };

  const handleRecordScanAudit = async (report: SystemScanReport, matchingRuleCount: number) => {
    if (!state) return;
    const warnCount = report.checks.filter((c) => c.status === 'warn').length;
    const logs = await appendAudit(state, {
      timestamp: report.timestamp,
      actor: state.settings.operatorName,
      target: `${report.hostname} (${report.osLabel})`,
      ruleCode: 'LOCAL-SCAN',
      frameworkCode: 'DIAG',
      action: `Analyse du système local (${report.source === 'tauri-native' ? 'IPC Rust natif' : 'API navigateur'})`,
      command:
        report.source === 'tauri-native'
          ? 'invoke("inspect_local_system")'
          : 'runLocalSystemScan()',
      stdout: `OS cible: ${report.detectedOsTarget} · ${matchingRuleCount} règle(s) associée(s) · ${warnCount} point(s) d’attention`,
      stderr: '',
      result: warnCount > 0 ? 'non_compliant' : 'compliant',
      beforeState: report.runtimeMode,
      afterState: `${report.checks.length} contrôles analysés`,
    });
    setState({ ...state, auditLogs: logs });
    showToast(`Analyse locale terminée (${report.osLabel}).`);
  };

  const handleSaveNetworkPolicy = async (
    policy: NetworkPortPolicy,
    targetOs: NetworkTargetOs,
  ) => {
    if (!state) return;
    const blocked = Object.entries(policy.ports)
      .filter(([, enabled]) => !enabled)
      .map(([k]) => k);
    const logs = await appendAudit(state, {
      timestamp: new Date().toISOString(),
      actor: state.settings.operatorName,
      target: `Politique réseau & ports (${targetOs})`,
      ruleCode: 'NET-USB-DNS',
      frameworkCode: 'POLICY',
      action: `Politique DNS (${policy.dnsPreset}) et ports enregistrée (${blocked.length} bloqué(s))`,
      command: `policy save --dns ${policy.dnsPreset} --os ${targetOs}`,
      stdout: `Ports bloqués : ${blocked.join(', ') || 'aucun'} · Chiffrement DNS : ${policy.dnsEncryptRequired ? 'requis' : 'optionnel'}`,
      stderr: '',
      result: 'config_change',
      beforeState: state.settings.networkPolicy?.dnsPreset ?? 'défaut',
      afterState: `${policy.dnsPreset} (${blocked.length} bloqué(s))`,
    });
    setState({
      ...state,
      settings: { ...state.settings, networkPolicy: policy },
      auditLogs: logs,
    });
    showToast('Politique DNS & ports enregistrée et journalisée.');
  };

  const handleUpdateSettings = (nextSettings: AppSettings) => {
    if (!state) return;
    setState({ ...state, settings: nextSettings });
  };

  const handleResetSampleData = async () => {
    const fresh = await buildFreshSeedState();
    setState(fresh);
    setIsLocked(false);
    showToast('Jeu de données d’exemple restauré.');
  };

  if (!state || !globalSummary) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#f6f8fb] text-sm text-slate-600 dark:bg-[#0b0f14] dark:text-slate-400">
        Initialisation du dépôt local sécurisé…
      </div>
    );
  }

  if (lockedActive && state.settings.accessLock) {
    return (
      <AppLockScreen
        accessLock={state.settings.accessLock}
        operatorName={state.settings.operatorName}
        onUnlock={handleUnlockAttempt}
      />
    );
  }

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === section)?.label ?? 'Référentiels';

  return (
    <div className="flex min-h-screen bg-[#f6f8fb] text-[#0f172a] dark:bg-[#0b0f14] dark:text-[#e6edf5]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-md focus:bg-blue-600 focus:px-3.5 focus:py-2 focus:text-xs focus:font-medium focus:text-white focus:shadow-lg focus:outline-none"
      >
        Aller au contenu principal
      </a>
      {/* Mobile Drawer Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-60 shrink-0 flex-col border-r border-slate-200 bg-white transition-transform duration-200 dark:border-slate-800 dark:bg-[#0e131b] lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <Shield className="h-4.5 w-4.5 text-blue-600 dark:text-blue-500" />
            <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              Kernyxa
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Fermer le menu"
            className="rounded p-1 text-slate-500 hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Navigation principale">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            const count =
              item.id === 'scripts'
                ? state.selectedScriptRuleIds.length
                : item.id === 'frameworks'
                  ? state.rules.length
                  : item.id === 'audit'
                    ? state.auditLogs.length
                    : null;

            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => {
                  setSection(item.id);
                  setMobileNavOpen(false);
                }}
                className={`flex w-full items-center justify-between rounded-md px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/10 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {count !== null && (
                  <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 px-4 py-3 text-[11px] text-slate-500 space-y-1 dark:border-slate-800 dark:text-slate-400">
          <div className="flex items-center justify-between">
            <span>Conformité globale</span>
            <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-200">
              {globalSummary.weightedScore}%
            </span>
          </div>
          <div>Stockage local · hors-ligne</div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar (strict single-row contract) */}
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white/95 px-4 backdrop-blur-xs sm:px-6 dark:border-slate-800 dark:bg-[#0e131b]/95">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Ouvrir le menu"
              className="rounded-md p-1.5 text-slate-600 hover:bg-slate-100 lg:hidden dark:text-slate-400 dark:hover:bg-slate-800"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 truncate">
              <span className="hidden sm:inline">Kernyxa</span>
              <span className="hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                {currentNavLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {lockEnabled && (
              <button
                type="button"
                onClick={() => handleLockNow()}
                aria-label="Verrouiller la session locale"
                title="Verrouiller la session"
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-800 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span className="hidden sm:inline">Verrouiller</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setInstallModalOpen(true)}
              aria-label="Installer Kernyxa sur plusieurs plateformes"
              title="Installer Kernyxa (Web/PWA, Windows, macOS, Linux, Mobile)"
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white shadow-xs transition-colors hover:bg-blue-700 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5 shrink-0" />
              <span>Installer</span>
            </button>
            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              aria-label="Raccourcis clavier"
              title="Raccourcis clavier (?)"
              className="hidden sm:inline-flex items-center justify-center rounded-md border border-slate-200 p-2 text-slate-600 hover:bg-slate-100 dark:border-slate-800 dark:text-slate-400 dark:hover:bg-slate-800"
            >
              <Keyboard className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() =>
                handleUpdateSettings({
                  ...state.settings,
                  theme: state.settings.theme === 'dark' ? 'light' : 'dark',
                })
              }
              aria-label="Basculer le thème sombre ou clair"
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-800 dark:text-slate-300 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {state.settings.theme === 'dark' ? (
                <>
                  <Sun className="h-3.5 w-3.5" />
                  Clair
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5" />
                  Sombre
                </>
              )}
            </button>
          </div>
        </header>

        {/* Active View */}
        <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-[1380px] flex-1 px-4 py-6 outline-none sm:px-6 lg:px-8">
          {section === 'frameworks' && (
            <FrameworksView
              frameworks={state.frameworks}
              rules={state.rules}
              selectedScriptRuleIds={state.selectedScriptRuleIds}
              ollamaSettings={state.settings.ollama}
              searchInputRef={searchInputRef}
              onCommitImport={(p) => void handleCommitImport(p)}
              onAddRule={(r) => void handleAddRule(r)}
              onDeleteRule={(id) => void handleDeleteRule(id)}
              onDeleteFramework={(id) => void handleDeleteFramework(id)}
              onToggleRuleOsTarget={(rId, osId) => void handleToggleRuleOsTarget(rId, osId)}
              onBulkAssignOsTarget={(ids, osId) => void handleBulkAssignOsTarget(ids, osId)}
              onUpdateRuleStatus={(id, st, w) => void handleUpdateRuleStatus(id, st, w)}
              onBulkUpdateStatus={(ids, st) => void handleBulkUpdateStatus(ids, st)}
              onToggleScriptQueue={handleToggleScriptQueue}
              onBulkAddToScriptQueue={handleBulkAddToScriptQueue}
              onOpenExecution={(ruleId) => {
                setPreselectedExecRuleId(ruleId);
                setSection('execution');
              }}
            />
          )}

          {section === 'dashboard' && (
            <DashboardView
              frameworks={state.frameworks}
              rules={state.rules}
              hosts={state.hosts}
              auditLogs={state.auditLogs}
              onNavigate={setSection}
            />
          )}

          {section === 'scan' && (
            <SystemScanView
              rules={state.rules}
              onRecordScanAudit={handleRecordScanAudit}
              onQueueRulesForScripts={handleBulkAddToScriptQueue}
              onNavigate={setSection}
              onOpenInstallModal={() => setInstallModalOpen(true)}
            />
          )}

          {section === 'network' && (
            <DnsPortsView
              policy={state.settings.networkPolicy ?? DEFAULT_NETWORK_POLICY}
              onChangePolicy={(next) =>
                setState({
                  ...state,
                  settings: { ...state.settings, networkPolicy: next },
                })
              }
              onSaveAndAudit={handleSaveNetworkPolicy}
            />
          )}

          {section === 'scripts' && (
            <ScriptsView
              rules={state.rules}
              selectedScriptRuleIds={state.selectedScriptRuleIds}
              onToggleScriptQueue={handleToggleScriptQueue}
              onSelectAllNonCompliant={() => {
                const openIds = state.rules
                  .filter((r) => r.status === 'non_compliant' || r.status === 'partial')
                  .map((r) => r.id);
                setState({ ...state, selectedScriptRuleIds: openIds });
                showToast(`${openIds.length} règle(s) non conforme(s) sélectionnée(s).`);
              }}
              onClearScriptQueue={() => setState({ ...state, selectedScriptRuleIds: [] })}
            />
          )}

          {section === 'execution' && (
            <ExecutionView
              frameworks={state.frameworks}
              rules={state.rules}
              hosts={state.hosts}
              snapshots={state.snapshots}
              settings={state.settings}
              preselectedRuleId={preselectedExecRuleId}
              onRecordExecution={handleRecordExecution}
              onRestoreSnapshot={handleRestoreSnapshot}
              onOpenInstallModal={() => setInstallModalOpen(true)}
            />
          )}

          {section === 'audit' && (
            <AuditView
              frameworks={state.frameworks}
              rules={state.rules}
              auditLogs={state.auditLogs}
              onUpdateRuleStatus={(id, st, w) => void handleUpdateRuleStatus(id, st, w)}
            />
          )}

          {section === 'settings' && (
            <SettingsView
              settings={state.settings}
              onUpdateSettings={handleUpdateSettings}
              onResetSampleData={handleResetSampleData}
              onOpenInstallModal={() => setInstallModalOpen(true)}
              onLockNow={() => handleLockNow()}
              onAuditSecurityEvent={handleAuditSecurityEvent}
            />
          )}
        </main>
      </div>

      {/* Offline banner (shown only when connectivity is lost) */}
      {!isOnline && (
        <div
          role="status"
          className="fixed bottom-5 left-5 z-50 flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-600 px-3.5 py-2 text-xs font-medium text-white shadow-lg"
        >
          <span className="h-2 w-2 rounded-full bg-white animate-pulse" />
          Mode hors ligne — les données locales restent disponibles.
        </div>
      )}

      {/* Subtle transient toast */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 rounded-md border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-medium text-white shadow-lg dark:border-slate-700 dark:bg-[#161e2a]"
        >
          {toast}
        </div>
      )}

      {/* Keyboard shortcuts modal */}
      {shortcutsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4"
          onClick={() => setShortcutsOpen(false)}
          role="dialog"
          aria-modal="true"
        >
          <div
            className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-[#111720]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Raccourcis clavier
              </h2>
              <button
                type="button"
                aria-label="Fermer les raccourcis clavier"
                onClick={() => setShortcutsOpen(false)}
                className="rounded p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <dl className="space-y-2 text-xs">
              {[
                ['Ctrl / ⌘ + K', 'Rechercher une règle'],
                ['1 – 8', 'Changer de module'],
                ['?', 'Afficher cette aide'],
                ['Échap', 'Fermer les fenêtres'],
              ].map(([k, v]) => (
                <div key={k} className="flex items-center justify-between">
                  <dt className="text-slate-600 dark:text-slate-400">{v}</dt>
                  <dd className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
                    {k}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      )}

      {/* Multi-platform install modal */}
      <InstallModal
        open={installModalOpen}
        onClose={() => setInstallModalOpen(false)}
        detectedPlatform={detectedPlatform}
        isPWAInstallable={isPWAInstallable}
        isPWAInstalled={isPWAInstalled}
        isIOS={isIOS}
        onTriggerPWAInstall={triggerPWAInstall}
        onNotify={showToast}
      />
    </div>
  );
}
