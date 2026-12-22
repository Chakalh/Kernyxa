import type {
  ComplianceStatus,
  Criticality,
  FrameworkFamily,
  OsTargetDef,
  OsTargetId,
  RuleCategory,
} from '../types';

export const OS_TARGETS: OsTargetDef[] = [
  {
    id: 'linux-debian',
    label: 'Linux Debian / Ubuntu',
    shortLabel: 'Debian/Ubuntu',
    family: 'Linux',
    description: 'Debian 12, Ubuntu 22.04 / 24.04 LTS',
    defaultShell: 'bash',
  },
  {
    id: 'linux-rhel',
    label: 'Linux RHEL / Rocky / Alma',
    shortLabel: 'RHEL/Rocky',
    family: 'Linux',
    description: 'RHEL 9, Rocky Linux 9, AlmaLinux 9',
    defaultShell: 'bash',
  },
  {
    id: 'linux-arch',
    label: 'Linux Arch',
    shortLabel: 'Arch Linux',
    family: 'Linux',
    description: 'Arch Linux rolling release',
    defaultShell: 'bash',
  },
  {
    id: 'windows-client',
    label: 'Windows 10 / 11',
    shortLabel: 'Win 10/11',
    family: 'Windows',
    description: 'Postes de travail Windows 10/11 Pro & Enterprise',
    defaultShell: 'powershell',
  },
  {
    id: 'windows-server',
    label: 'Windows Server',
    shortLabel: 'Win Server',
    family: 'Windows',
    description: 'Windows Server 2019 / 2022 / 2025',
    defaultShell: 'powershell',
  },
  {
    id: 'macos',
    label: 'macOS',
    shortLabel: 'macOS',
    family: 'macOS',
    description: 'macOS 14 Sonoma / 15 Sequoia',
    defaultShell: 'bash',
  },
  {
    id: 'android',
    label: 'Android',
    shortLabel: 'Android',
    family: 'Mobile',
    description: 'Android 13 / 14 / 15, Enterprise & profils durcis (ADB / DPC)',
    defaultShell: 'adb',
  },
  {
    id: 'ios',
    label: 'iOS / iPadOS',
    shortLabel: 'iOS',
    family: 'Mobile',
    description: 'iOS 17 / 18 & iPadOS supervisés (MDM / .mobileconfig)',
    defaultShell: 'mobileconfig',
  },
  {
    id: 'containers',
    label: 'Conteneurs (Docker / OCI)',
    shortLabel: 'Conteneurs',
    family: 'Conteneurs',
    description: 'Docker Engine, images OCI, runtime containerd',
    defaultShell: 'bash',
  },
];

export const OS_TARGET_MAP: Record<OsTargetId, OsTargetDef> = OS_TARGETS.reduce(
  (acc, item) => {
    acc[item.id] = item;
    return acc;
  },
  {} as Record<OsTargetId, OsTargetDef>,
);

export const FRAMEWORK_FAMILY_META: Record<
  FrameworkFamily,
  { label: string; shortLabel: string; description: string }
> = {
  CIS: {
    label: 'CIS Benchmarks',
    shortLabel: 'CIS',
    description: 'Référentiels consensuels internationaux de durcissement système',
  },
  ANSSI: {
    label: 'ANSSI',
    shortLabel: 'ANSSI',
    description: 'Recommandations de sécurité françaises (BP-028 Linux, Windows, conteneurs)',
  },
  NIST: {
    label: 'NIST',
    shortLabel: 'NIST',
    description: 'Contrôles SP 800-53 / SP 800-171 et guides de configuration sécurisée',
  },
  DISA_STIG: {
    label: 'DISA STIG',
    shortLabel: 'STIG',
    description: 'Security Technical Implementation Guides à exigences strictes',
  },
  CUSTOM: {
    label: 'Profil personnalisé',
    shortLabel: 'Custom',
    description: 'Référentiels internes ou importés sur mesure',
  },
};

export const CRITICALITY_META: Record<
  Criticality,
  { label: string; weight: number; textClass: string; barClass: string }
> = {
  critical: {
    label: 'Critique',
    weight: 4,
    textClass: 'text-red-600 dark:text-red-400',
    barClass: 'bg-red-600 dark:bg-red-500',
  },
  high: {
    label: 'Élevé',
    weight: 3,
    textClass: 'text-amber-600 dark:text-amber-400',
    barClass: 'bg-amber-600 dark:bg-amber-500',
  },
  medium: {
    label: 'Moyen',
    weight: 2,
    textClass: 'text-sky-700 dark:text-sky-400',
    barClass: 'bg-sky-600 dark:bg-sky-500',
  },
  low: {
    label: 'Faible',
    weight: 1,
    textClass: 'text-slate-600 dark:text-slate-400',
    barClass: 'bg-slate-500 dark:bg-slate-400',
  },
};

export const STATUS_META: Record<
  ComplianceStatus,
  { label: string; shortLabel: string; textClass: string; dotClass: string; scoreFactor: number | null }
> = {
  compliant: {
    label: 'Conforme',
    shortLabel: 'Conforme',
    textClass: 'text-emerald-700 dark:text-emerald-400',
    dotClass: 'bg-emerald-600 dark:bg-emerald-500',
    scoreFactor: 1,
  },
  partial: {
    label: 'Partiel',
    shortLabel: 'Partiel',
    textClass: 'text-amber-700 dark:text-amber-400',
    dotClass: 'bg-amber-600 dark:bg-amber-500',
    scoreFactor: 0.5,
  },
  non_compliant: {
    label: 'Non conforme',
    shortLabel: 'Écart',
    textClass: 'text-red-700 dark:text-red-400',
    dotClass: 'bg-red-600 dark:bg-red-500',
    scoreFactor: 0,
  },
  waived: {
    label: 'Dérogation',
    shortLabel: 'Dérogation',
    textClass: 'text-indigo-700 dark:text-indigo-400',
    dotClass: 'bg-indigo-600 dark:bg-indigo-400',
    scoreFactor: null, // Excluded from penalty denominator while active (non-expired)
  },
  not_assessed: {
    label: 'Non évalué',
    shortLabel: 'Non évalué',
    textClass: 'text-slate-600 dark:text-slate-400',
    dotClass: 'bg-slate-400 dark:bg-slate-500',
    scoreFactor: null,
  },
};

export const RULE_CATEGORIES: RuleCategory[] = [
  'Accès & SSH',
  'Noyau & sysctl',
  'Pare-feu & Réseau',
  'Comptes & Authentification',
  'Audit & Journalisation',
  'Système de fichiers & Chiffrement',
  'Services & Conteneurs',
  'Politique système',
];
