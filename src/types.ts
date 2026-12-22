export type OsTargetId =
  | 'linux-debian'
  | 'linux-rhel'
  | 'linux-arch'
  | 'windows-client'
  | 'windows-server'
  | 'macos'
  | 'android'
  | 'ios'
  | 'containers';

export type FrameworkFamily = 'CIS' | 'ANSSI' | 'NIST' | 'DISA_STIG' | 'CUSTOM';

export type Criticality = 'critical' | 'high' | 'medium' | 'low';

export type ComplianceStatus =
  | 'compliant'
  | 'non_compliant'
  | 'partial'
  | 'waived'
  | 'not_assessed';

export type RuleCategory =
  | 'Accès & SSH'
  | 'Noyau & sysctl'
  | 'Pare-feu & Réseau'
  | 'Comptes & Authentification'
  | 'Audit & Journalisation'
  | 'Système de fichiers & Chiffrement'
  | 'Services & Conteneurs'
  | 'Politique système';

export interface OsTargetDef {
  id: OsTargetId;
  label: string;
  shortLabel: string;
  family: 'Linux' | 'Windows' | 'macOS' | 'Mobile' | 'Conteneurs';
  description: string;
  defaultShell: 'bash' | 'powershell' | 'adb' | 'mobileconfig';
}

export interface SecurityFramework {
  id: string;
  code: string;
  name: string;
  family: FrameworkFamily;
  version: string;
  publisher: string;
  description: string;
  defaultOsTargets: OsTargetId[];
  sourceFormat?: 'built-in' | 'json' | 'yaml' | 'manual';
  importedAt?: string;
  updatedAt: string;
}

export interface WaiverInfo {
  reason: string;
  approvedBy: string;
  createdAt: string;
  expiresAt: string; // ISO YYYY-MM-DD
  compensatingControl?: string;
}

export interface SecurityRule {
  id: string; // Unique internal key
  code: string; // e.g., CIS-5.2.4, ANSSI-R34, NIST-AC-17
  frameworkId: string;
  title: string;
  category: RuleCategory;
  criticality: Criticality;
  osTargets: OsTargetId[];
  description: string;
  riskDescription: string;
  potentialImpact: string;
  applyCommand: string;
  verifyCommand: string;
  rollbackCommand: string;
  expectedValue?: string;
  configPath?: string;
  status: ComplianceStatus;
  lastCheckedAt?: string;
  lastObservedValue?: string;
  waiver?: WaiverInfo;
  references?: string[];
  destructive?: boolean;
  requiresReboot?: boolean;
}

export interface ManagedHost {
  id: string;
  name: string;
  hostname: string;
  osTarget: OsTargetId;
  osVersion: string;
  connectionType: 'local' | 'ssh' | 'winrm' | 'adb' | 'mdm';
  sshUser?: string;
  sshPort?: number;
  keyringAlias?: string;
  lastScanAt: string;
  environment: 'Production' | 'Pré-production' | 'Poste admin' | 'Lab';
}

export interface SnapshotEntry {
  id: string;
  hostId: string;
  hostName: string;
  osTarget: OsTargetId;
  label: string;
  createdAt: string;
  filePath: string;
  sha256: string;
  ruleIds: string[];
  beforeContent: string;
  afterContent: string;
  restoredAt?: string;
}

export type AuditResult =
  | 'compliant'
  | 'non_compliant'
  | 'failed'
  | 'rollback'
  | 'waived'
  | 'dry_run'
  | 'import'
  | 'snapshot'
  | 'config_change';

export interface AuditLogEntry {
  index: number;
  id: string;
  timestamp: string;
  actor: string;
  target: string;
  ruleCode: string;
  frameworkCode: string;
  action: string;
  command: string;
  stdout: string;
  stderr: string;
  result: AuditResult;
  beforeState: string;
  afterState: string;
  prevHash: string;
  entryHash: string;
}

export interface OllamaSettings {
  enabled: boolean;
  baseUrl: string;
  model: string;
  timeoutSec: number;
}

export type DnsPresetId =
  | 'system'
  | 'quad9'
  | 'cloudflare'
  | 'mullvad'
  | 'adguard'
  | 'custom';

export type PortPolicyKey =
  | 'usbStorage'
  | 'usbDataLocked'
  | 'thunderbolt'
  | 'sdCard'
  | 'camera'
  | 'microphone'
  | 'bluetooth'
  | 'wifi'
  | 'nfc'
  | 'ethernet'
  | 'proximityShare';

export interface NetworkPortPolicy {
  dnsPreset: DnsPresetId;
  dnsPrimary: string;
  dnsSecondary: string;
  dnsDotHostname: string;
  dnsEncryptRequired: boolean;
  ports: Record<PortPolicyKey, boolean>; // true = autorisé/activé, false = bloqué/désactivé
}

export interface AccessLockSettings {
  enabled: boolean;
  passwordHash: string;
  salt: string;
  iterations: number;
  autoLockMinutes: number; // 0 = disabled
  lockOnHidden: boolean;
  failedAttempts: number;
  lockedUntil?: string; // ISO timestamp
}

export interface AppSettings {
  theme: 'dark' | 'light';
  operatorName: string;
  enforceDryRun: boolean;
  requireElevationConfirm: boolean;
  ollama: OllamaSettings;
  networkPolicy?: NetworkPortPolicy;
  accessLock?: AccessLockSettings;
}

export type NavSection =
  | 'frameworks'
  | 'dashboard'
  | 'scan'
  | 'network'
  | 'scripts'
  | 'execution'
  | 'audit'
  | 'settings';

export interface AppState {
  version: number;
  frameworks: SecurityFramework[];
  rules: SecurityRule[];
  hosts: ManagedHost[];
  snapshots: SnapshotEntry[];
  auditLogs: AuditLogEntry[];
  selectedScriptRuleIds: string[];
  settings: AppSettings;
}

export interface ValidationIssue {
  level: 'error' | 'warning';
  path: string;
  message: string;
}

export interface ParsedImportResult {
  format: 'json' | 'yaml';
  frameworkMeta?: Partial<SecurityFramework>;
  rules: SecurityRule[];
  issues: ValidationIssue[];
  duplicateCodes: string[];
}
