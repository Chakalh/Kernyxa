import type { OsTargetId } from '../types';

export type ScanCheckStatus = 'pass' | 'warn' | 'info' | 'requires_native';

export interface SystemScanCheck {
  id: string;
  category: string;
  label: string;
  status: ScanCheckStatus;
  value: string;
  detail: string;
}

export interface SystemScanReport {
  timestamp: string;
  source: 'tauri-native' | 'browser-local';
  runtimeMode: 'Tauri Bureau (natif)' | 'PWA installée (standalone)' | 'Navigateur web';
  osLabel: string;
  osVersion: string;
  architecture: string;
  detectedOsTarget: OsTargetId;
  hostname: string;
  browserLabel: string;
  cpuCores: number | null;
  memoryGb: number | null;
  locale: string;
  timeZone: string;
  screenInfo: string;
  isSecureContext: boolean;
  isOnline: boolean;
  checks: SystemScanCheck[];
}

interface TauriNativeCheck {
  id: string;
  category: string;
  label: string;
  status: 'pass' | 'warn' | 'info';
  value: string;
  detail: string;
}

interface TauriNativeReport {
  os_family: string;
  os_label: string;
  arch: string;
  hostname: string;
  cpu_cores: number;
  is_elevated: boolean;
  checks: TauriNativeCheck[];
}

interface NavigatorUAData {
  platform?: string;
  brands?: { brand: string; version: string }[];
  getHighEntropyValues?: (
    hints: string[],
  ) => Promise<{ architecture?: string; bitness?: string; platformVersion?: string; platform?: string }>;
}

function getTauriInvoke(): ((cmd: string) => Promise<unknown>) | null {
  if (typeof window === 'undefined') return null;
  const internals = (
    window as unknown as {
      __TAURI_INTERNALS__?: { invoke?: (cmd: string) => Promise<unknown> };
    }
  ).__TAURI_INTERNALS__;
  return typeof internals?.invoke === 'function' ? internals.invoke : null;
}

function parseBrowserLabel(ua: string): string {
  if (/edg\/([\d.]+)/i.test(ua)) return `Edge ${ua.match(/edg\/([\d.]+)/i)?.[1] ?? ''}`.trim();
  if (/opr\/([\d.]+)/i.test(ua)) return `Opera ${ua.match(/opr\/([\d.]+)/i)?.[1] ?? ''}`.trim();
  if (/chrome\/([\d.]+)/i.test(ua) && !/chromium/i.test(ua)) {
    return `Chrome ${ua.match(/chrome\/([\d.]+)/i)?.[1]?.split('.')[0] ?? ''}`.trim();
  }
  if (/firefox\/([\d.]+)/i.test(ua)) {
    return `Firefox ${ua.match(/firefox\/([\d.]+)/i)?.[1]?.split('.')[0] ?? ''}`.trim();
  }
  if (/version\/([\d.]+).*safari/i.test(ua)) {
    return `Safari ${ua.match(/version\/([\d.]+)/i)?.[1] ?? ''}`.trim();
  }
  return 'Navigateur web';
}

function mapOsToTarget(rawOs: string, ua: string): { target: OsTargetId; label: string } {
  const s = `${rawOs} ${ua}`.toLowerCase();
  if (/iphone|ipad|ipod/.test(s)) return { target: 'ios', label: 'iOS / iPadOS' };
  if (/android/.test(s)) return { target: 'android', label: 'Android' };
  if (/windows|win32|win64/.test(s)) {
    return { target: 'windows-client', label: 'Windows' };
  }
  if (/mac os|macintosh|darwin|macos/.test(s)) {
    return { target: 'macos', label: 'macOS' };
  }
  if (/rhel|rocky|alma|fedora|centos|red hat/.test(s)) {
    return { target: 'linux-rhel', label: 'Linux (RHEL/Fedora)' };
  }
  if (/arch/.test(s)) return { target: 'linux-arch', label: 'Linux (Arch)' };
  return { target: 'linux-debian', label: 'Linux' };
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 Mo';
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} Go`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(1)} Mo`;
}

export async function runLocalSystemScan(): Promise<SystemScanReport> {
  const timestamp = new Date().toISOString();
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  const uaData = (navigator as unknown as { userAgentData?: NavigatorUAData }).userAgentData;
  const isStandalone =
    typeof window !== 'undefined' &&
    (window.matchMedia('(display-mode: standalone)').matches ||
      (window.navigator as unknown as { standalone?: boolean }).standalone === true);

  let highEntropy: {
    architecture?: string;
    bitness?: string;
    platformVersion?: string;
    platform?: string;
  } = {};
  if (uaData?.getHighEntropyValues) {
    try {
      highEntropy = await uaData.getHighEntropyValues([
        'architecture',
        'bitness',
        'platform',
        'platformVersion',
      ]);
    } catch {
      // Optional API, ignore rejection
    }
  }

  const locale = Intl.DateTimeFormat().resolvedOptions().locale || navigator.language || '—';
  const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone || '—';
  const screenInfo =
    typeof window !== 'undefined' && window.screen
      ? `${window.screen.width}×${window.screen.height} @${window.devicePixelRatio || 1}x`
      : '—';
  const cpuCores =
    typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : null;
  const memoryGb =
    typeof (navigator as unknown as { deviceMemory?: number }).deviceMemory === 'number'
      ? (navigator as unknown as { deviceMemory: number }).deviceMemory
      : null;

  const isSecureContext = typeof window !== 'undefined' ? window.isSecureContext : false;
  const isOnline = typeof navigator !== 'undefined' ? navigator.onLine : true;
  const browserLabel = parseBrowserLabel(ua);

  // 1) Try native Tauri Rust backend first when running in desktop bundle
  const tauriInvoke = getTauriInvoke();
  if (tauriInvoke) {
    try {
      const native = (await tauriInvoke('inspect_local_system')) as TauriNativeReport;
      const mapped = mapOsToTarget(native.os_family, native.os_label);
      return {
        timestamp,
        source: 'tauri-native',
        runtimeMode: 'Tauri Bureau (natif)',
        osLabel: native.os_label,
        osVersion: native.os_family,
        architecture: native.arch,
        detectedOsTarget: mapped.target,
        hostname: native.hostname,
        browserLabel,
        cpuCores: native.cpu_cores,
        memoryGb,
        locale,
        timeZone,
        screenInfo,
        isSecureContext: true,
        isOnline,
        checks: native.checks.map((c) => ({
          id: c.id,
          category: c.category,
          label: c.label,
          status: c.status,
          value: c.value,
          detail: c.detail,
        })),
      };
    } catch {
      // Fallback to browser inspection if IPC fails
    }
  }

  // 2) Real browser / PWA diagnostic
  const rawPlatform = highEntropy.platform || uaData?.platform || navigator.platform || 'inconnu';
  const mapped = mapOsToTarget(rawPlatform, ua);
  const archParts = [highEntropy.architecture, highEntropy.bitness ? `${highEntropy.bitness}-bit` : '']
    .filter(Boolean)
    .join(' ');

  const checks: SystemScanCheck[] = [];

  checks.push({
    id: 'ctx-secure',
    category: 'Transport & Contexte',
    label: 'Contexte sécurisé (HTTPS / localhost)',
    status: isSecureContext ? 'pass' : 'warn',
    value: isSecureContext ? 'Actif (chiffré)' : 'Non sécurisé (HTTP)',
    detail: isSecureContext
      ? 'Requis pour WebCrypto, Service Worker et l’installation PWA.'
      : 'Déployez en HTTPS ou localhost pour activer les API de sécurité locales.',
  });

  // Real WebCrypto SHA-256 self-test
  let cryptoOk = false;
  try {
    if (window.crypto?.subtle) {
      const digest = await window.crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode('kernyxa-self-test'),
      );
      cryptoOk = digest.byteLength === 32;
    }
  } catch {
    cryptoOk = false;
  }
  checks.push({
    id: 'ctx-webcrypto',
    category: 'Cryptographie',
    label: 'WebCrypto SHA-256 (chaînage d’audit)',
    status: cryptoOk ? 'pass' : 'warn',
    value: cryptoOk ? 'Opérationnel (32 octets)' : 'Indisponible',
    detail: cryptoOk
      ? 'Garantit la vérification d’intégrité locale des journaux et snapshots.'
      : 'Impossible de signer cryptographiquement le journal local dans ce contexte.',
  });

  // Service Worker check
  let swStatus: ScanCheckStatus = 'warn';
  let swValue = 'Non enregistré';
  let swDetail = 'Rechargez la page en contexte sécurisé pour activer le cache hors ligne.';
  try {
    if ('serviceWorker' in navigator) {
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg?.active) {
        swStatus = 'pass';
        swValue = 'Actif (hors ligne prêt)';
        swDetail = `Portée : ${reg.scope}`;
      } else if (reg?.installing || reg?.waiting) {
        swStatus = 'info';
        swValue = 'Initialisation en cours';
        swDetail = 'Le service worker est en cours d’activation.';
      }
    } else {
      swValue = 'Non pris en charge';
    }
  } catch {
    swStatus = 'info';
    swValue = 'Accès restreint';
    swDetail = 'Le navigateur restreint l’inspection du service worker dans ce cadre.';
  }
  checks.push({
    id: 'pwa-sw',
    category: 'Autonomie locale',
    label: 'Service Worker hors ligne',
    status: swStatus,
    value: swValue,
    detail: swDetail,
  });

  // Storage quota check
  let storageValue = 'localStorage actif';
  let storageDetail = 'Les référentiels et le journal d’audit sont conservés localement.';
  let storageStatus: ScanCheckStatus = 'pass';
  try {
    const probeKey = '__kernyxa_probe__';
    localStorage.setItem(probeKey, '1');
    localStorage.removeItem(probeKey);
    if (navigator.storage?.estimate) {
      const est = await navigator.storage.estimate();
      if (est.quota) {
        storageValue = `${formatBytes(est.usage ?? 0)} / ${formatBytes(est.quota)}`;
        storageDetail = 'Stockage persistant navigateur accessible (estimation réelle).';
      }
    }
  } catch {
    storageStatus = 'warn';
    storageValue = 'Restreint ou plein';
    storageDetail = 'Vérifiez que la navigation privée ne bloque pas le stockage local.';
  }
  checks.push({
    id: 'storage-quota',
    category: 'Autonomie locale',
    label: 'Stockage local & quota',
    status: storageStatus,
    value: storageValue,
    detail: storageDetail,
  });

  // Standalone installation check
  checks.push({
    id: 'runtime-mode',
    category: 'Déploiement',
    label: 'Mode d’exécution de Kernyxa',
    status: isStandalone ? 'pass' : 'info',
    value: isStandalone ? 'Application installée (standalone)' : 'Onglet navigateur web',
    detail: isStandalone
      ? 'Fenêtre isolée sans barre d’adresse.'
      : 'Installez la PWA ou le paquet natif Tauri v2 pour un accès autonome.',
  });

  // Automation / WebDriver indicator
  const isAutomated = Boolean((navigator as unknown as { webdriver?: boolean }).webdriver);
  checks.push({
    id: 'env-webdriver',
    category: 'Intégrité client',
    label: 'Automatisation / WebDriver',
    status: isAutomated ? 'warn' : 'pass',
    value: isAutomated ? 'Détectée (webdriver=true)' : 'Session interactive standard',
    detail: isAutomated
      ? 'Le navigateur indique être piloté par un outil d’automatisation.'
      : 'Aucun drapeau d’automatisation exposé par le navigateur.',
  });

  // Do Not Track
  const dnt = navigator.doNotTrack;
  checks.push({
    id: 'env-dnt',
    category: 'Confidentialité',
    label: 'Signal Do Not Track',
    status: dnt === '1' ? 'pass' : 'info',
    value: dnt === '1' ? 'Activé (1)' : dnt === '0' ? 'Désactivé (0)' : 'Non défini',
    detail: 'Kernyxa ne transmet aucune télémétrie indépendamment de ce réglage.',
  });

  // Honest disclosure of OS-level checks requiring native Tauri or script
  checks.push({
    id: 'native-firewall',
    category: 'Système OS (natif)',
    label: 'Pare-feu local & ports ouverts',
    status: 'requires_native',
    value: 'Hors portée navigateur',
    detail: 'Sandbox navigateur : utilisez la version Tauri v2 ou le script généré pour auditer le pare-feu OS.',
  });
  checks.push({
    id: 'native-disk-encryption',
    category: 'Système OS (natif)',
    label: 'Chiffrement disque (BitLocker / FileVault / LUKS / FBE)',
    status: 'requires_native',
    value: 'Hors portée navigateur',
    detail: 'Vérifiable via le backend Rust natif (src-tauri/) ou le script d’audit dédié à votre OS.',
  });
  checks.push({
    id: 'native-privileges',
    category: 'Système OS (natif)',
    label: 'Politiques SSH, sysctl, registre & droits admin',
    status: 'requires_native',
    value: 'Hors portée navigateur',
    detail: 'Téléchargez le script adapté à votre OS depuis l’onglet Scripts pour un audit local complet.',
  });

  return {
    timestamp,
    source: 'browser-local',
    runtimeMode: isStandalone ? 'PWA installée (standalone)' : 'Navigateur web',
    osLabel: mapped.label,
    osVersion: highEntropy.platformVersion ? `${rawPlatform} ${highEntropy.platformVersion}` : rawPlatform,
    architecture: archParts || 'non exposée',
    detectedOsTarget: mapped.target,
    hostname: window.location.hostname || 'localhost',
    browserLabel,
    cpuCores,
    memoryGb,
    locale,
    timeZone,
    screenInfo,
    isSecureContext,
    isOnline,
    checks,
  };
}
