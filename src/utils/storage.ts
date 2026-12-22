import {
  SEED_FRAMEWORKS,
  SEED_HOSTS,
  SEED_RULES,
  SEED_SNAPSHOTS,
  createInitialSeedBase,
} from '../data/seedData';
import type { AppState, AuditLogEntry } from '../types';
import { createSignedAuditEntry } from './crypto';

const STORAGE_KEY = 'kernyxa_local_state_v1';
const LEGACY_STORAGE_KEY = 'bastionhard_local_state_v1';

export function loadStoredState(): AppState | null {
  try {
    const raw =
      localStorage.getItem(STORAGE_KEY) ?? localStorage.getItem(LEGACY_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AppState;
    if (!parsed || !Array.isArray(parsed.frameworks) || !Array.isArray(parsed.rules)) {
      return null;
    }

    // Non-destructive upgrade from v1 -> v2 (adds Android & iOS built-in pack once)
    if ((parsed.version ?? 1) < 2) {
      const fwIds = new Set(parsed.frameworks.map((f) => f.id));
      const ruleIds = new Set(parsed.rules.map((r) => r.id));
      const hostIds = new Set((parsed.hosts ?? []).map((h) => h.id));
      const snapIds = new Set((parsed.snapshots ?? []).map((s) => s.id));

      return {
        ...parsed,
        version: 2,
        frameworks: [
          ...parsed.frameworks,
          ...SEED_FRAMEWORKS.filter((f) => !fwIds.has(f.id)),
        ],
        rules: [
          ...parsed.rules,
          ...SEED_RULES.filter((r) => !ruleIds.has(r.id)),
        ],
        hosts: [
          ...(parsed.hosts ?? []),
          ...SEED_HOSTS.filter((h) => !hostIds.has(h.id)),
        ],
        snapshots: [
          ...(parsed.snapshots ?? []),
          ...SEED_SNAPSHOTS.filter((s) => !snapIds.has(s.id)),
        ],
      };
    }

    return parsed;
  } catch {
    return null;
  }
}

export function saveStoredState(state: AppState): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Quota exceeded or restricted storage
  }
}

export async function buildFreshSeedState(): Promise<AppState> {
  const base = createInitialSeedBase();
  let logs: AuditLogEntry[] = [];

  logs = [
    ...logs,
    await createSignedAuditEntry(logs, {
      timestamp: '2026-12-20T08:05:12Z',
      actor: 'opérateur.local',
      target: 'macbook-admin (macOS)',
      ruleCode: 'STIG-MAC-1020',
      frameworkCode: 'DISA-STIG-MAC',
      action: 'Application pare-feu applicatif & mode furtif',
      command:
        '/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on && --setstealthmode on',
      stdout: 'Firewall is enabled. (State = 1)\nStealth mode enabled',
      stderr: '',
      result: 'compliant',
      beforeState: 'globalstate=0, stealth=0',
      afterState: 'globalstate=1, stealth=1',
    }),
  ];

  logs = [
    ...logs,
    await createSignedAuditEntry(logs, {
      timestamp: '2026-12-20T09:12:41Z',
      actor: 'opérateur.local',
      target: 'srv-web-01 (Debian 12)',
      ruleCode: 'CIS-5.2.10',
      frameworkCode: 'CIS-LNX-2.0',
      action: 'Snapshot automatique créé avant modification SSH',
      command: 'snapshot /etc/ssh/sshd_config',
      stdout: 'SHA-256: 8f3c2a9b4e11d7c02985af6c…c9a6e301',
      stderr: '',
      result: 'snapshot',
      beforeState: 'PermitRootLogin prohibit-password',
      afterState: 'sauvegardé localement',
    }),
  ];

  logs = [
    ...logs,
    await createSignedAuditEntry(logs, {
      timestamp: '2026-12-20T09:14:03Z',
      actor: 'opérateur.local',
      target: 'srv-web-01 (Debian 12)',
      ruleCode: 'CIS-5.2.10',
      frameworkCode: 'CIS-LNX-2.0',
      action: 'Durcissement SSH PermitRootLogin no',
      command:
        "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd",
      stdout: 'sshd -t OK · permitrootlogin no',
      stderr: '',
      result: 'compliant',
      beforeState: 'PermitRootLogin prohibit-password',
      afterState: 'PermitRootLogin no',
    }),
  ];

  logs = [
    ...logs,
    await createSignedAuditEntry(logs, {
      timestamp: '2026-12-20T09:18:20Z',
      actor: 'opérateur.local',
      target: 'dc-ad-01 (Windows Server 2022)',
      ruleCode: 'ANSSI-WIN-PSLOG',
      frameworkCode: 'ANSSI-BP028',
      action: 'Simulation (dry-run) journalisation Script Block',
      command: 'Set-ItemProperty HKLM:\\...\\ScriptBlockLogging EnableScriptBlockLogging=1',
      stdout: '[DRY-RUN] Valeur actuelle: non configuré -> Valeur cible: 1',
      stderr: '',
      result: 'dry_run',
      beforeState: 'non configuré',
      afterState: 'inchangé (dry-run)',
    }),
  ];

  logs = [
    ...logs,
    await createSignedAuditEntry(logs, {
      timestamp: '2026-12-20T09:25:00Z',
      actor: 'opérateur.local',
      target: 'srv-web-01 (Debian 12)',
      ruleCode: 'CIS-3.1.1',
      frameworkCode: 'CIS-LNX-2.0',
      action: 'Dérogation enregistrée (expiration 2026-12-01 — revue requise)',
      command: 'waiver add CIS-3.1.1',
      stdout: 'Justification archivée : hôte Docker Compose avec NAT bridge.',
      stderr: '',
      result: 'waived',
      beforeState: 'non_compliant',
      afterState: 'waived (exp. 2026-12-01)',
    }),
  ];

  return {
    ...base,
    auditLogs: logs,
  };
}
