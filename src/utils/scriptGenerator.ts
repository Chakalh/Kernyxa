import { CRITICALITY_META } from '../data/catalog';
import type { SecurityRule } from '../types';

export type ScriptFormat = 'bash' | 'powershell' | 'ansible';

export interface ScriptOptions {
  format: ScriptFormat;
  dryRun: boolean;
  includeVerify: boolean;
  includeRollback: boolean;
}

export function generateHardeningScript(rules: SecurityRule[], options: ScriptOptions): string {
  if (rules.length === 0) {
    return '# Sélectionnez au moins une règle dans les référentiels pour générer un script.';
  }

  const stamp = new Date().toISOString();

  if (options.format === 'bash') {
    const lines: string[] = [
      '#!/usr/bin/env bash',
      '# Généré localement par Kernyxa — Aucune télémétrie',
      `# Date : ${stamp}`,
      `# Mode simulation (dry-run) : ${options.dryRun ? 'ACTIVÉ' : 'EXÉCUTION RÉELLE'}`,
      `# Contrôles inclus : ${rules.length}`,
      'set -euo pipefail',
      '',
      `DRY_RUN=${options.dryRun ? 'true' : 'false'}`,
      '',
      'run_cmd() {',
      '  local desc="$1"',
      '  local cmd="$2"',
      '  if [[ "$DRY_RUN" == "true" ]]; then',
      '    printf "[DRY-RUN] %s -> %s\\n" "$desc" "$cmd"',
      '  else',
      '    printf "[APPLY]   %s\\n" "$desc"',
      '    bash -c "$cmd"',
      '  fi',
      '}',
      '',
      'if [[ "$DRY_RUN" == "false" && "$EUID" -ne 0 ]]; then',
      '  echo "Erreur : élévation de privilèges requise (sudo)." >&2',
      '  exit 1',
      'fi',
      '',
    ];

    for (const rule of rules) {
      lines.push(`# ------------------------------------------------------------------`);
      lines.push(`# ${rule.code} [${CRITICALITY_META[rule.criticality].label}] — ${rule.title}`);
      lines.push(`# Cibles : ${rule.osTargets.join(', ')}`);
      if (options.includeVerify) {
        lines.push(`# Pré-contrôle : ${rule.verifyCommand.replace(/\n/g, ' ')}`);
      }
      const escapedApply = rule.applyCommand.replace(/"/g, '\\"');
      lines.push(`run_cmd "${rule.code}" "${escapedApply}"`);
      if (options.includeVerify && !options.dryRun) {
        lines.push(`bash -c "${rule.verifyCommand.replace(/"/g, '\\"')}" || echo "[ALERTE] Post-contrôle échoué : ${rule.code}"`);
      }
      if (options.includeRollback) {
        lines.push(`# Rollback (${rule.code}) : ${rule.rollbackCommand.replace(/\n/g, ' ')}`);
      }
      lines.push('');
    }

    lines.push('echo "Campagne terminée."');
    return lines.join('\n');
  }

  if (options.format === 'powershell') {
    const lines: string[] = [
      '#Requires -RunAsAdministrator',
      '<#',
      '  Généré localement par Kernyxa — Aucune télémétrie',
      `  Date : ${stamp}`,
      `  Mode simulation (WhatIf / Dry-Run) : ${options.dryRun ? 'ACTIVÉ' : 'EXÉCUTION RÉELLE'}`,
      `  Contrôles inclus : ${rules.length}`,
      '#>',
      "$ErrorActionPreference = 'Stop'",
      `$DryRun = ${options.dryRun ? '$true' : '$false'}`,
      '',
      'function Invoke-HardeningStep {',
      '  param([string]$Code, [string]$Command)',
      '  if ($DryRun) {',
      '    Write-Host "[DRY-RUN] $Code -> $Command" -ForegroundColor Yellow',
      '  } else {',
      '    Write-Host "[APPLY]   $Code" -ForegroundColor Cyan',
      '    Invoke-Expression $Command',
      '  }',
      '}',
      '',
    ];

    for (const rule of rules) {
      lines.push(`# ${rule.code} [${CRITICALITY_META[rule.criticality].label}] — ${rule.title}`);
      const safeApply = rule.applyCommand.replace(/'/g, "''");
      lines.push(`Invoke-HardeningStep -Code '${rule.code}' -Command '${safeApply}'`);
      if (options.includeVerify) {
        lines.push(`# Vérification : ${rule.verifyCommand.replace(/\n/g, ' ')}`);
      }
      if (options.includeRollback) {
        lines.push(`# Rollback : ${rule.rollbackCommand.replace(/\n/g, ' ')}`);
      }
      lines.push('');
    }

    lines.push('Write-Host "Exécution terminée." -ForegroundColor Green');
    return lines.join('\n');
  }

  // Ansible YAML Playbook
  const lines: string[] = [
    '---',
    '# Généré localement par Kernyxa — Aucune télémétrie',
    `# Date : ${stamp}`,
    `- name: Campagne de durcissement multi-OS (${rules.length} contrôles)`,
    '  hosts: hardening_targets',
    '  become: true',
    `  vars:`,
    `    kernyxa_dry_run: ${options.dryRun ? 'true' : 'false'}`,
    '  tasks:',
  ];

  for (const rule of rules) {
    const isWin = rule.osTargets.every((t) => t.startsWith('windows'));
    const moduleName = isWin ? 'ansible.windows.win_shell' : 'ansible.builtin.shell';
    const safeTitle = `${rule.code} - ${rule.title}`.replace(/"/g, "'");
    lines.push(`    - name: "${safeTitle}"`);
    lines.push(`      ${moduleName}: |`);
    rule.applyCommand.split('\n').forEach((l) => lines.push(`        ${l}`));
    lines.push('      check_mode: "{{ kernyxa_dry_run }}"');
    lines.push('      tags:');
    lines.push(`        - "${rule.code}"`);
    lines.push(`        - "${rule.criticality}"`);
    if (options.includeVerify) {
      lines.push(`    - name: "Vérifier ${rule.code}"`);
      lines.push(`      ${moduleName}: |`);
      rule.verifyCommand.split('\n').forEach((l) => lines.push(`        ${l}`));
      lines.push('      changed_when: false');
      lines.push('      failed_when: false');
    }
    if (options.includeRollback) {
      lines.push(`      # Rollback : ${rule.rollbackCommand.replace(/\n/g, ' ')}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
