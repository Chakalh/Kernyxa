import type { ManagedHost, OsTargetId, SecurityRule } from '../types';
import type { ScriptFormat } from './scriptGenerator';

export interface RemediationRequest {
  actor: string;
  host: ManagedHost;
  rule: SecurityRule;
  frameworkCode: string;
  mode: 'dry_run' | 'apply' | 'rollback';
  userConfirmedElevation: boolean;
  confirmationCode?: string;
}

export interface RemediationOutcome {
  executedLive: boolean;
  nativeAvailable: boolean;
  exitCode: number;
  stdout: string;
  stderr: string;
  beforeState: string;
  afterState: string;
}

interface TauriExecutionResponse {
  exit_code: number;
  stdout: string;
  stderr: string;
  before_state: string;
  after_state: string;
  executed_live: boolean;
}

function getTauriInvoke():
  | ((cmd: string, args?: Record<string, unknown>) => Promise<unknown>)
  | null {
  if (typeof window === 'undefined') return null;
  const internals = (
    window as unknown as {
      __TAURI_INTERNALS__?: {
        invoke?: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
      };
    }
  ).__TAURI_INTERNALS__;
  return typeof internals?.invoke === 'function' ? internals.invoke : null;
}

export function isNativeExecutorAvailable(): boolean {
  return getTauriInvoke() !== null;
}

export function getPreferredScriptFormat(osTarget: OsTargetId): {
  format: ScriptFormat;
  extension: string;
  mimeType: string;
  label: string;
} {
  if (osTarget === 'windows-client' || osTarget === 'windows-server') {
    return {
      format: 'powershell',
      extension: 'ps1',
      mimeType: 'text/plain;charset=utf-8',
      label: 'PowerShell (.ps1)',
    };
  }
  if (osTarget === 'android') {
    return {
      format: 'adb',
      extension: 'sh',
      mimeType: 'text/x-shellscript;charset=utf-8',
      label: 'Script ADB (.sh)',
    };
  }
  if (osTarget === 'ios') {
    return {
      format: 'mobileconfig',
      extension: 'mobileconfig',
      mimeType: 'application/x-apple-aspen-config',
      label: 'Profil iOS (.mobileconfig)',
    };
  }
  return {
    format: 'bash',
    extension: 'sh',
    mimeType: 'text/x-shellscript;charset=utf-8',
    label: 'Script Bash (.sh)',
  };
}

export async function executeRemediation(
  req: RemediationRequest,
): Promise<RemediationOutcome> {
  const invoke = getTauriInvoke();
  const command =
    req.mode === 'rollback' ? req.rule.rollbackCommand : req.rule.applyCommand;

  if (invoke) {
    try {
      const res = (await invoke('execute_controlled_command', {
        req: {
          actor: req.actor,
          target_label: `${req.host.name} (${req.host.connectionType.toUpperCase()})`,
          connection_type: req.host.connectionType,
          keyring_alias: req.host.keyringAlias ?? null,
          rule_code: req.rule.code,
          framework_code: req.frameworkCode,
          command,
          verify_command: req.rule.verifyCommand,
          dry_run: req.mode === 'dry_run',
          user_confirmed_elevation: req.userConfirmedElevation,
          confirmation_code: req.confirmationCode ?? null,
        },
      })) as TauriExecutionResponse;

      return {
        executedLive: res.executed_live,
        nativeAvailable: true,
        exitCode: res.exit_code,
        stdout: res.stdout,
        stderr: res.stderr,
        beforeState: res.before_state,
        afterState: res.after_state,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erreur IPC Tauri';
      return {
        executedLive: false,
        nativeAvailable: true,
        exitCode: 1,
        stdout: '',
        stderr: msg,
        beforeState: req.rule.lastObservedValue ?? 'inconnu',
        afterState: 'échec IPC',
      };
    }
  }

  // Web / PWA fallback: honest reporting without pretending privileged shell ran
  if (req.mode === 'dry_run') {
    return {
      executedLive: false,
      nativeAvailable: false,
      exitCode: 0,
      stdout: `[DRY-RUN] Simulation locale : aucune modification appliquée.\nCommande prévue : ${command}\nValeur cible attendue : ${req.rule.expectedValue ?? 'conforme'}`,
      stderr: '',
      beforeState: req.rule.lastObservedValue ?? 'non évalué',
      afterState: 'inchangé (dry-run)',
    };
  }

  return {
    executedLive: false,
    nativeAvailable: false,
    exitCode: 0,
    stdout: `Paquet exécutable réel généré pour ${req.rule.code} sur ${req.host.name}.\nExécutez le fichier téléchargé avec privilèges élevés sur la machine cible, ou lancez Kernyxa via la version bureau native Tauri v2 pour une exécution directe.`,
    stderr: '',
    beforeState: req.rule.lastObservedValue ?? 'non évalué',
    afterState: 'en attente d’exécution sur la cible',
  };
}
