import { DNS_PRESETS, isValidHostname, isValidIpv4OrIpv6 } from '../data/networkPolicies';
import type { NetworkPortPolicy } from '../types';

export type NetworkTargetOs = 'linux' | 'windows' | 'macos' | 'android' | 'ios';

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function resolveDns(policy: NetworkPortPolicy) {
  const preset = DNS_PRESETS.find((p) => p.id === policy.dnsPreset);
  const primary =
    policy.dnsPreset === 'custom' ? policy.dnsPrimary.trim() : preset?.primary ?? '';
  const secondary =
    policy.dnsPreset === 'custom' ? policy.dnsSecondary.trim() : preset?.secondary ?? '';
  const dotHostname =
    policy.dnsPreset === 'custom' ? policy.dnsDotHostname.trim() : preset?.dotHostname ?? '';
  const dohUrl =
    policy.dnsPreset === 'custom'
      ? dotHostname && isValidHostname(dotHostname)
        ? `https://${dotHostname}/dns-query`
        : ''
      : preset?.dohUrl ?? '';
  const safePrimary = isValidIpv4OrIpv6(primary) ? primary : '';
  const safeSecondary = isValidIpv4OrIpv6(secondary) ? secondary : '';
  const safeDot = isValidHostname(dotHostname) ? dotHostname : '';
  return {
    presetLabel: preset?.label ?? policy.dnsPreset,
    primary: safePrimary,
    secondary: safeSecondary,
    dotHostname: safeDot,
    dohUrl,
    isSystem: policy.dnsPreset === 'system' || (!safePrimary && !safeDot),
  };
}

export function getNetworkScriptMeta(os: NetworkTargetOs): {
  extension: string;
  mimeType: string;
  label: string;
} {
  if (os === 'windows') {
    return { extension: 'ps1', mimeType: 'text/plain;charset=utf-8', label: 'Windows (.ps1)' };
  }
  if (os === 'ios') {
    return {
      extension: 'mobileconfig',
      mimeType: 'application/x-apple-aspen-config',
      label: 'iOS (.mobileconfig)',
    };
  }
  if (os === 'android') {
    return { extension: 'sh', mimeType: 'text/x-shellscript;charset=utf-8', label: 'Android ADB (.sh)' };
  }
  if (os === 'macos') {
    return { extension: 'sh', mimeType: 'text/x-shellscript;charset=utf-8', label: 'macOS (.sh)' };
  }
  return { extension: 'sh', mimeType: 'text/x-shellscript;charset=utf-8', label: 'Linux (.sh)' };
}

export function generateNetworkPortScript(
  policy: NetworkPortPolicy,
  os: NetworkTargetOs,
): string {
  const dns = resolveDns(policy);
  const p = policy.ports;
  const stamp = new Date().toISOString();

  if (os === 'linux') {
    const dnsList = [dns.primary, dns.secondary].filter(Boolean).join(' ');
    const lines = [
      '#!/usr/bin/env bash',
      '# Kernyxa — Politique DNS, USB, ports physiques & sans fil (Linux)',
      `# Date : ${stamp}`,
      'set -euo pipefail',
      '',
      'if [[ "$EUID" -ne 0 ]]; then echo "Exécuter avec sudo." >&2; exit 1; fi',
      '',
      '# --- 1. Configuration DNS ---',
    ];
    if (dns.isSystem) {
      lines.push('# DNS laissé en mode système / DHCP');
      lines.push('rm -f /etc/systemd/resolved.conf.d/90-kernyxa-dns.conf');
    } else {
      lines.push('mkdir -p /etc/systemd/resolved.conf.d');
      lines.push('cat <<EOF > /etc/systemd/resolved.conf.d/90-kernyxa-dns.conf');
      lines.push('[Resolve]');
      if (dnsList) lines.push(`DNS=${dns.dotHostname ? `${dns.primary}#${dns.dotHostname}` : dnsList}`);
      if (policy.dnsEncryptRequired && dns.dotHostname) {
        lines.push('DNSOverTLS=yes');
      } else {
        lines.push('DNSOverTLS=opportunistic');
      }
      lines.push('DNSSEC=yes');
      lines.push('EOF');
    }
    lines.push('systemctl restart systemd-resolved 2>/dev/null || true');
    lines.push('');
    lines.push('# --- 2. Ports physiques & périphériques noyau ---');
    lines.push('MODPROBE_CONF=/etc/modprobe.d/90-kernyxa-ports.conf');
    lines.push(': > "$MODPROBE_CONF"');
    if (!p.usbStorage) {
      lines.push('echo "install usb-storage /bin/true" >> "$MODPROBE_CONF"');
      lines.push('echo "blacklist usb-storage" >> "$MODPROBE_CONF"');
    }
    if (!p.thunderbolt) {
      lines.push('echo "install thunderbolt /bin/true" >> "$MODPROBE_CONF"');
    }
    if (!p.sdCard) {
      lines.push('echo "install mmc_core /bin/true" >> "$MODPROBE_CONF"');
    }
    if (!p.camera) {
      lines.push('echo "install uvcvideo /bin/true" >> "$MODPROBE_CONF"');
    }
    const micEnabled = p.microphone !== false;
    if (!micEnabled) {
      lines.push('# Blocage microphone / capture audio');
      lines.push('command -v amixer >/dev/null && amixer -q set Capture nocap || true');
      lines.push('command -v pactl >/dev/null && pactl set-source-mute @DEFAULT_SOURCE@ 1 || true');
      lines.push('command -v wpctl >/dev/null && wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 1 || true');
    } else {
      lines.push('# Entrées audio / microphone autorisés');
      lines.push('command -v pactl >/dev/null && pactl set-source-mute @DEFAULT_SOURCE@ 0 || true');
    }
    lines.push(
      p.usbDataLocked
        ? '# USB données / ADB autorisés'
        : '# Restreindre les nouveaux périphériques USB via USBGuard si installé\ncommand -v usbguard >/dev/null && systemctl enable --now usbguard || true',
    );
    lines.push('');
    lines.push('# --- 3. Ports sans fil & interfaces réseau ---');
    lines.push(`command -v rfkill >/dev/null && rfkill ${p.bluetooth ? 'unblock' : 'block'} bluetooth || true`);
    lines.push(`command -v rfkill >/dev/null && rfkill ${p.wifi ? 'unblock' : 'block'} wifi || true`);
    lines.push(
      p.nfc
        ? 'command -v rfkill >/dev/null && rfkill unblock nfc || true'
        : 'command -v rfkill >/dev/null && rfkill block nfc || true',
    );
    lines.push(
      p.ethernet
        ? '# Interface Ethernet filaire maintenue active'
        : '# ATTENTION : désactivation Ethernet filaire\nfor nic in /sys/class/net/e*; do [ -e "$nic" ] && ip link set "$(basename "$nic")" down || true; done',
    );
    lines.push(
      p.proximityShare
        ? 'systemctl enable --now avahi-daemon 2>/dev/null || true'
        : 'systemctl disable --now avahi-daemon.socket avahi-daemon.service 2>/dev/null || true',
    );
    lines.push('');
    lines.push('echo "Politique DNS & ports Linux appliquée."');
    return lines.join('\n');
  }

  if (os === 'windows') {
    const serverList = [dns.primary, dns.secondary].filter(Boolean).map((ip) => `'${ip}'`).join(', ');
    const lines = [
      '#Requires -RunAsAdministrator',
      '# Kernyxa — Politique DNS, USB, ports physiques & sans fil (Windows 10/11 & Server)',
      `# Date : ${stamp}`,
      "$ErrorActionPreference = 'Stop'",
      '',
      '# --- 1. Configuration DNS ---',
    ];
    if (dns.isSystem) {
      lines.push("Get-NetAdapter | Where-Object Status -eq 'Up' | Set-DnsClientServerAddress -ResetServerAddresses");
    } else if (serverList) {
      lines.push(`$DnsServers = @(${serverList})`);
      lines.push("Get-NetAdapter | Where-Object Status -eq 'Up' | Set-DnsClientServerAddress -ServerAddresses $DnsServers");
      if (policy.dnsEncryptRequired && dns.dohUrl) {
        lines.push(
          `Add-DnsClientDohServerAddress -ServerAddress '${dns.primary}' -DohTemplate '${dns.dohUrl}' -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction SilentlyContinue`,
        );
      }
    }
    lines.push('');
    lines.push('# --- 2. Ports physiques ---');
    lines.push(
      `Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' -Name 'Start' -Value ${p.usbStorage ? 3 : 4} -Type DWord`,
    );
    lines.push(
      p.thunderbolt
        ? '# Thunderbolt / PCIe autorisé'
        : "Get-PnpDevice -FriendlyName '*Thunderbolt*' -ErrorAction SilentlyContinue | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue",
    );
    lines.push(
      p.camera
        ? "Get-PnpDevice -Class Camera -ErrorAction SilentlyContinue | Enable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
        : "Get-PnpDevice -Class Camera -ErrorAction SilentlyContinue | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue",
    );
    const winMicEnabled = p.microphone !== false;
    lines.push(
      `New-Item -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone' -Name 'Value' -Value '${winMicEnabled ? 'Allow' : 'Deny'}' -Type String`,
    );
    if (!winMicEnabled) {
      lines.push(
        "Get-PnpDevice -Class AudioEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Microphone|Mic' } | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue",
      );
    }
    lines.push(
      p.sdCard
        ? '# Lecteur SD autorisé'
        : "Get-PnpDevice -FriendlyName '*SD Host*','*Card Reader*' -ErrorAction SilentlyContinue | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue",
    );
    lines.push('');
    lines.push('# --- 3. Ports sans fil & réseau ---');
    lines.push(
      p.bluetooth
        ? "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Enable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue"
        : "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Disable-PnpDevice -Confirm:$false -ErrorAction SilentlyContinue",
    );
    lines.push(
      p.wifi
        ? "Get-NetAdapter -Physical | Where-Object MediaType -match '802.11' | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
        : "Get-NetAdapter -Physical | Where-Object MediaType -match '802.11' | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue",
    );
    lines.push(
      p.ethernet
        ? '# Ethernet filaire maintenu actif'
        : "Get-NetAdapter -Physical | Where-Object MediaType -match '802.3' | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue",
    );
    lines.push(
      p.proximityShare
        ? '# Découverte / LLMNR autorisé'
        : "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name 'EnableMulticast' -Value 0 -Type DWord",
    );
    lines.push('');
    lines.push('Write-Host "Politique DNS & ports Windows appliquée." -ForegroundColor Green');
    return lines.join('\n');
  }

  if (os === 'macos') {
    const dnsArgs = dns.isSystem ? 'Empty' : [dns.primary, dns.secondary].filter(Boolean).join(' ');
    return [
      '#!/usr/bin/env bash',
      '# Kernyxa — Politique DNS, USB & interfaces (macOS)',
      `# Date : ${stamp}`,
      'set -euo pipefail',
      '',
      '# --- 1. Configuration DNS sur l’interface Wi-Fi / Ethernet active ---',
      'SERVICE=$(networksetup -listallnetworkservices | tail -n +2 | grep -v "^\\*" | head -n1)',
      `networksetup -setdnsservers "$SERVICE" ${dnsArgs || 'Empty'}`,
      policy.dnsEncryptRequired && dns.dotHostname
        ? `# Pour DoT/DoH natif macOS, utilisez également le profil .mobileconfig (${dns.dotHostname}).`
        : '# Résolution DNS standard configurée.',
      '',
      '# --- 2. Bluetooth, Wi-Fi & AirDrop ---',
      p.wifi ? 'networksetup -setairportpower en0 on 2>/dev/null || true' : 'networksetup -setairportpower en0 off 2>/dev/null || true',
      p.bluetooth
        ? 'command -v blueutil >/dev/null && blueutil --power 1 || echo "# Installer blueutil pour piloter Bluetooth"'
        : 'command -v blueutil >/dev/null && blueutil --power 0 || echo "# Installer blueutil pour désactiver Bluetooth"',
      `defaults write com.apple.NetworkBrowser DisableAirDrop -bool ${p.proximityShare ? 'false' : 'true'}`,
      p.microphone !== false
        ? "osascript -e 'set volume input volume 75' 2>/dev/null || true"
        : "osascript -e 'set volume input volume 0' 2>/dev/null || true # Volume entrée micro coupé (blocage TCC via MDM recommandé)",
      '',
      '# --- 3. Ports physiques ---',
      p.usbStorage
        ? '# Stockage USB autorisé'
        : '# Blocage stockage USB recommandé via MDM (com.apple.systempolicy.control / EndpointSecurity)',
      p.usbDataLocked
        ? '# Accessoires USB verrouillés autorisés'
        : '# Restriction accessoires USB recommandée via profil MDM supervisé',
      '',
      'echo "Politique macOS appliquée."',
    ].join('\n');
  }

  if (os === 'android') {
    return [
      '#!/usr/bin/env bash',
      '# Kernyxa — Politique DNS privé, USB/ADB & radios (Android via ADB)',
      `# Date : ${stamp}`,
      'set -euo pipefail',
      '',
      '# --- 1. DNS privé (DNS-over-TLS) ---',
      dns.isSystem
        ? 'adb shell settings put global private_dns_mode opportunistic'
        : dns.dotHostname
          ? `adb shell settings put global private_dns_mode hostname\nadb shell settings put global private_dns_specifier ${dns.dotHostname}`
          : `# Renseignez un nom d’hôte DoT pour le DNS privé Android (ex. dns.quad9.net)\nadb shell settings put global private_dns_mode opportunistic`,
      '',
      '# --- 2. Radios & ports sans fil ---',
      `adb shell settings put global bluetooth_on ${p.bluetooth ? 1 : 0}`,
      `adb shell settings put global ble_scan_always_enabled ${p.bluetooth ? 1 : 0}`,
      `adb shell settings put global wifi_on ${p.wifi ? 1 : 0}`,
      p.nfc ? 'adb shell svc nfc enable 2>/dev/null || true' : 'adb shell svc nfc disable 2>/dev/null || true',
      p.microphone !== false
        ? 'adb shell cmd sensor_privacy disable 0 microphone 2>/dev/null || true'
        : 'adb shell cmd sensor_privacy enable 0 microphone 2>/dev/null || true',
      '',
      '# --- 3. USB & Débogage ADB (appliquer en dernier) ---',
      p.usbDataLocked
        ? '# Débogage USB maintenu actif'
        : 'adb shell settings put global adb_enabled 0\nadb shell settings put global development_settings_enabled 0',
      '',
      'echo "Politique Android ADB terminée."',
    ].join('\n');
  }

  // iOS .mobileconfig XML profile
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    `<!-- Kernyxa — Profil iOS/iPadOS DNS, USB & Interfaces (${stamp}) -->`,
    '<plist version="1.0">',
    '  <dict>',
    '    <key>PayloadContent</key>',
    '    <array>',
  ];

  if (!dns.isSystem && (dns.dotHostname || dns.primary)) {
    lines.push('      <dict>');
    lines.push('        <key>PayloadType</key>');
    lines.push('        <string>com.apple.dnsSettings.managed</string>');
    lines.push('        <key>PayloadVersion</key>');
    lines.push('        <integer>1</integer>');
    lines.push('        <key>PayloadIdentifier</key>');
    lines.push('        <string>fr.kernyxa.ios.dns</string>');
    lines.push('        <key>PayloadUUID</key>');
    lines.push('        <string>7B12E450-1122-4333-8444-555566667777</string>');
    lines.push('        <key>PayloadDisplayName</key>');
    lines.push(`        <string>Kernyxa DNS — ${escapeXml(dns.presetLabel)}</string>`);
    lines.push('        <key>DNSSettings</key>');
    lines.push('        <dict>');
    if (dns.dotHostname) {
      lines.push('          <key>DNSProtocol</key>');
      lines.push('          <string>TLS</string>');
      lines.push('          <key>ServerName</key>');
      lines.push(`          <string>${escapeXml(dns.dotHostname)}</string>`);
    }
    if (dns.primary || dns.secondary) {
      lines.push('          <key>ServerAddresses</key>');
      lines.push('          <array>');
      if (dns.primary) lines.push(`            <string>${escapeXml(dns.primary)}</string>`);
      if (dns.secondary) lines.push(`            <string>${escapeXml(dns.secondary)}</string>`);
      lines.push('          </array>');
    }
    lines.push('        </dict>');
    lines.push('      </dict>');
  }

  lines.push('      <dict>');
  lines.push('        <key>PayloadType</key>');
  lines.push('        <string>com.apple.applicationaccess</string>');
  lines.push('        <key>PayloadVersion</key>');
  lines.push('        <integer>1</integer>');
  lines.push('        <key>PayloadIdentifier</key>');
  lines.push('        <string>fr.kernyxa.ios.ports</string>');
  lines.push('        <key>PayloadUUID</key>');
  lines.push('        <string>8C23F560-2233-4444-9555-666677778888</string>');
  lines.push('        <key>PayloadDisplayName</key>');
  lines.push('        <string>Kernyxa — Ports, USB &amp; Interfaces</string>');
  lines.push('        <key>allowUSBRestrictedMode</key>');
  lines.push(`        <${p.usbDataLocked ? 'true' : 'false'}/>`);
  lines.push('        <key>allowAirDrop</key>');
  lines.push(`        <${p.proximityShare ? 'true' : 'false'}/>`);
  lines.push('        <key>allowCamera</key>');
  lines.push(`        <${p.camera ? 'true' : 'false'}/>`);
  lines.push('        <key>allowDictation</key>');
  lines.push(`        <${p.microphone !== false ? 'true' : 'false'}/>`);
  lines.push('        <key>allowVoiceDialing</key>');
  lines.push(`        <${p.microphone !== false ? 'true' : 'false'}/>`);
  lines.push('        <key>allowBluetoothModification</key>');
  lines.push(`        <${p.bluetooth ? 'true' : 'false'}/>`);
  lines.push('      </dict>');
  lines.push('    </array>');
  lines.push('    <key>PayloadDisplayName</key>');
  lines.push('    <string>Kernyxa — Politique DNS, USB &amp; Ports</string>');
  lines.push('    <key>PayloadIdentifier</key>');
  lines.push('    <string>fr.kernyxa.ios.networkpolicy</string>');
  lines.push('    <key>PayloadOrganization</key>');
  lines.push('    <string>Kernyxa (local, hors-ligne)</string>');
  lines.push('    <key>PayloadScope</key>');
  lines.push('    <string>System</string>');
  lines.push('    <key>PayloadType</key>');
  lines.push('    <string>Configuration</string>');
  lines.push('    <key>PayloadUUID</key>');
  lines.push('    <string>9D34A670-3344-4555-A666-777788889999</string>');
  lines.push('    <key>PayloadVersion</key>');
  lines.push('    <integer>1</integer>');
  lines.push('  </dict>');
  lines.push('</plist>');
  return lines.join('\n');
}
