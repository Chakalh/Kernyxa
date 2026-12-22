import { CRITICALITY_META } from '../data/catalog';
import type { SecurityRule } from '../types';

export type ScriptFormat = 'bash' | 'powershell' | 'ansible' | 'adb' | 'mobileconfig';

export interface ScriptOptions {
  format: ScriptFormat;
  dryRun: boolean;
  includeVerify: boolean;
  includeRollback: boolean;
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function parseMobileconfigDirective(command: string): {
  payloadType: string;
  entries: { key: string; value: string }[];
} | null {
  const match = command.match(/mobileconfig:\s*([a-zA-Z0-9._-]+)\s*\{([^}]*)\}/);
  if (!match) return null;
  const payloadType = match[1].trim();
  const entries = match[2]
    .split(',')
    .map((pair) => pair.trim())
    .filter(Boolean)
    .map((pair) => {
      const [rawKey, ...rest] = pair.split(':');
      return {
        key: (rawKey ?? '').trim(),
        value: rest.join(':').trim(),
      };
    })
    .filter((entry) => entry.key.length > 0 && entry.value.length > 0);
  return { payloadType, entries };
}

function formatPlistValue(raw: string): string {
  const lower = raw.toLowerCase();
  if (lower === 'true') return '<true/>';
  if (lower === 'false') return '<false/>';
  if (/^-?\d+$/.test(raw)) return `<integer>${raw}</integer>`;
  return `<string>${escapeXml(raw)}</string>`;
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

  if (options.format === 'adb') {
    const androidRules = rules.filter((r) => r.osTargets.includes('android'));
    const targetRules = androidRules.length > 0 ? androidRules : rules;
    const lines: string[] = [
      '#!/usr/bin/env bash',
      '# Généré localement par Kernyxa — Durcissement Android via ADB',
      `# Date : ${stamp}`,
      `# Mode simulation (dry-run) : ${options.dryRun ? 'ACTIVÉ' : 'EXÉCUTION RÉELLE'}`,
      `# Contrôles Android inclus : ${targetRules.length}`,
      'set -euo pipefail',
      '',
      `DRY_RUN=${options.dryRun ? 'true' : 'false'}`,
      'ADB_BIN="${ADB_BIN:-adb}"',
      '',
      'if ! command -v "$ADB_BIN" >/dev/null 2>&1; then',
      '  echo "Erreur : adb (Android Platform Tools) est requis." >&2',
      '  exit 1',
      'fi',
      '',
      'DEVICE_COUNT=$("$ADB_BIN" devices | awk \'NR>1 && $2=="device"{c++} END{print c+0}\')',
      'if [[ "$DRY_RUN" == "false" && "$DEVICE_COUNT" -eq 0 ]]; then',
      '  echo "Erreur : aucun terminal Android autorisé détecté via ADB." >&2',
      '  exit 1',
      'fi',
      '',
      'run_adb() {',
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
    ];

    if (androidRules.length === 0) {
      lines.push('# Note : aucune règle spécifiquement marquée "android" dans la sélection ; export générique.');
      lines.push('');
    }

    for (const rule of targetRules) {
      lines.push('# ------------------------------------------------------------------');
      lines.push(`# ${rule.code} [${CRITICALITY_META[rule.criticality].label}] — ${rule.title}`);
      if (options.includeVerify) {
        lines.push(`# Pré-contrôle : ${rule.verifyCommand.replace(/\n/g, ' ')}`);
      }
      const escapedApply = rule.applyCommand.replace(/"/g, '\\"');
      lines.push(`run_adb "${rule.code}" "${escapedApply}"`);
      if (options.includeVerify && !options.dryRun) {
        lines.push(
          `bash -c "${rule.verifyCommand.replace(/"/g, '\\"')}" || echo "[ALERTE] Post-contrôle échoué : ${rule.code}"`,
        );
      }
      if (options.includeRollback) {
        lines.push(`# Rollback (${rule.code}) : ${rule.rollbackCommand.replace(/\n/g, ' ')}`);
      }
      lines.push('');
    }

    lines.push('echo "Durcissement Android terminé."');
    return lines.join('\n');
  }

  if (options.format === 'mobileconfig') {
    const iosRules = rules.filter((r) => r.osTargets.includes('ios'));
    const targetRules = iosRules.length > 0 ? iosRules : rules;
    const grouped = new Map<string, { entries: Map<string, string>; codes: string[] }>();

    for (const rule of targetRules) {
      const parsed = parseMobileconfigDirective(rule.applyCommand);
      if (!parsed) continue;
      if (!grouped.has(parsed.payloadType)) {
        grouped.set(parsed.payloadType, { entries: new Map(), codes: [] });
      }
      const group = grouped.get(parsed.payloadType)!;
      group.codes.push(rule.code);
      for (const entry of parsed.entries) {
        group.entries.set(entry.key, entry.value);
      }
    }

    const lines: string[] = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      `<!-- Généré localement par Kernyxa — Profil de durcissement iOS/iPadOS (.mobileconfig) -->`,
      `<!-- Date : ${stamp} | Mode : ${options.dryRun ? 'BROUILLON (à relire avant déploiement MDM)' : 'PRÊT MDM'} -->`,
      '<plist version="1.0">',
      '  <dict>',
      '    <key>PayloadContent</key>',
      '    <array>',
    ];

    let idx = 1;
    for (const [payloadType, group] of grouped.entries()) {
      lines.push(`      <!-- Contrôles : ${escapeXml(group.codes.join(', '))} -->`);
      lines.push('      <dict>');
      lines.push('        <key>PayloadType</key>');
      lines.push(`        <string>${escapeXml(payloadType)}</string>`);
      lines.push('        <key>PayloadVersion</key>');
      lines.push('        <integer>1</integer>');
      lines.push('        <key>PayloadIdentifier</key>');
      lines.push(`        <string>fr.kernyxa.ios.${escapeXml(payloadType)}.${idx}</string>`);
      lines.push('        <key>PayloadUUID</key>');
      lines.push(`        <string>6A4F9E10-2B3C-4D5E-8F9A-00000000000${idx}</string>`);
      lines.push('        <key>PayloadDisplayName</key>');
      lines.push(`        <string>Kernyxa — ${escapeXml(group.codes.join(', '))}</string>`);
      for (const [key, val] of group.entries.entries()) {
        lines.push(`        <key>${escapeXml(key)}</key>`);
        lines.push(`        ${formatPlistValue(val)}`);
      }
      lines.push('      </dict>');
      idx += 1;
    }

    if (grouped.size === 0) {
      lines.push('      <!-- Aucune directive "mobileconfig:" détectée dans les règles sélectionnées. -->');
      for (const rule of targetRules) {
        lines.push(`      <!-- ${escapeXml(rule.code)} : ${escapeXml(rule.title)} -->`);
      }
    }

    lines.push('    </array>');
    lines.push('    <key>PayloadDisplayName</key>');
    lines.push('    <string>Kernyxa — Durcissement iOS / iPadOS</string>');
    lines.push('    <key>PayloadIdentifier</key>');
    lines.push('    <string>fr.kernyxa.ios.hardening</string>');
    lines.push('    <key>PayloadOrganization</key>');
    lines.push('    <string>Kernyxa (local, hors-ligne)</string>');
    lines.push('    <key>PayloadRemovalDisallowed</key>');
    lines.push(`    <${options.dryRun ? 'false' : 'true'}/>`);
    lines.push('    <key>PayloadScope</key>');
    lines.push('    <string>System</string>');
    lines.push('    <key>PayloadType</key>');
    lines.push('    <string>Configuration</string>');
    lines.push('    <key>PayloadUUID</key>');
    lines.push('    <string>9C8B7A60-1D2E-4F3A-9B8C-000000000001</string>');
    lines.push('    <key>PayloadVersion</key>');
    lines.push('    <integer>1</integer>');
    lines.push('  </dict>');
    lines.push('</plist>');

    if (options.includeVerify || options.includeRollback) {
      lines.push('');
      for (const rule of targetRules) {
        if (options.includeVerify) {
          lines.push(`<!-- Vérification ${escapeXml(rule.code)} : ${escapeXml(rule.verifyCommand.replace(/\n/g, ' '))} -->`);
        }
        if (options.includeRollback) {
          lines.push(`<!-- Rollback ${escapeXml(rule.code)} : ${escapeXml(rule.rollbackCommand.replace(/\n/g, ' '))} -->`);
        }
      }
    }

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
