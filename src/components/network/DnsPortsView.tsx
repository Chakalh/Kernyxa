import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Save,
  ShieldCheck,
  Usb,
  Wifi,
} from 'lucide-react';
import {
  DEFAULT_NETWORK_POLICY,
  DNS_PRESETS,
  PORT_CONTROLS,
  isValidHostname,
  isValidIpv4OrIpv6,
} from '../../data/networkPolicies';
import type { DnsPresetId, NetworkPortPolicy, PortPolicyKey } from '../../types';
import {
  generateNetworkPortScript,
  getNetworkScriptMeta,
  type NetworkTargetOs,
} from '../../utils/networkScriptGenerator';
import { triggerFileDownload } from '../../utils/parser';

interface DnsPortsViewProps {
  policy: NetworkPortPolicy;
  onChangePolicy: (next: NetworkPortPolicy) => void;
  onSaveAndAudit: (policy: NetworkPortPolicy, targetOs: NetworkTargetOs) => Promise<void>;
}

const TARGET_OS_TABS: { id: NetworkTargetOs; label: string }[] = [
  { id: 'linux', label: 'Linux' },
  { id: 'windows', label: 'Windows' },
  { id: 'macos', label: 'macOS' },
  { id: 'android', label: 'Android (ADB)' },
  { id: 'ios', label: 'iOS (.mobileconfig)' },
];

export const DnsPortsView: React.FC<DnsPortsViewProps> = ({
  policy,
  onChangePolicy,
  onSaveAndAudit,
}) => {
  const [targetOs, setTargetOs] = useState<NetworkTargetOs>('linux');
  const [copied, setCopied] = useState(false);

  const physicalPorts = useMemo(
    () => PORT_CONTROLS.filter((p) => p.group === 'physical'),
    [],
  );
  const wirelessPorts = useMemo(
    () => PORT_CONTROLS.filter((p) => p.group === 'wireless'),
    [],
  );

  const isPortEnabled = (key: PortPolicyKey) =>
    key === 'microphone' ? policy.ports.microphone !== false : Boolean(policy.ports[key]);

  const blockedCount = PORT_CONTROLS.filter((item) => !isPortEnabled(item.key)).length;
  const activePreset = DNS_PRESETS.find((p) => p.id === policy.dnsPreset);

  const primaryInvalid =
    policy.dnsPreset === 'custom' &&
    policy.dnsPrimary.trim().length > 0 &&
    !isValidIpv4OrIpv6(policy.dnsPrimary);
  const secondaryInvalid =
    policy.dnsPreset === 'custom' &&
    policy.dnsSecondary.trim().length > 0 &&
    !isValidIpv4OrIpv6(policy.dnsSecondary);
  const dotInvalid =
    policy.dnsPreset === 'custom' &&
    policy.dnsDotHostname.trim().length > 0 &&
    !isValidHostname(policy.dnsDotHostname);

  const generatedScript = useMemo(
    () => generateNetworkPortScript(policy, targetOs),
    [policy, targetOs],
  );
  const scriptMeta = getNetworkScriptMeta(targetOs);

  const handleSelectPreset = (presetId: DnsPresetId) => {
    const preset = DNS_PRESETS.find((p) => p.id === presetId);
    onChangePolicy({
      ...policy,
      dnsPreset: presetId,
      dnsPrimary: presetId === 'custom' ? policy.dnsPrimary : preset?.primary ?? '',
      dnsSecondary: presetId === 'custom' ? policy.dnsSecondary : preset?.secondary ?? '',
      dnsDotHostname:
        presetId === 'custom' ? policy.dnsDotHostname : preset?.dotHostname ?? '',
    });
  };

  const handleTogglePort = (key: PortPolicyKey) => {
    const currentlyEnabled = isPortEnabled(key);
    onChangePolicy({
      ...policy,
      ports: {
        ...policy.ports,
        [key]: !currentlyEnabled,
      },
    });
  };

  const applyQuickProfile = (mode: 'standard' | 'hardened' | 'strict') => {
    if (mode === 'standard') {
      onChangePolicy({
        ...DEFAULT_NETWORK_POLICY,
        dnsPreset: 'system',
        dnsPrimary: '',
        dnsSecondary: '',
        dnsDotHostname: '',
        dnsEncryptRequired: false,
        ports: {
          usbStorage: true,
          usbDataLocked: true,
          thunderbolt: true,
          sdCard: true,
          camera: true,
          microphone: true,
          bluetooth: true,
          wifi: true,
          nfc: true,
          ethernet: true,
          proximityShare: true,
        },
      });
    } else if (mode === 'hardened') {
      onChangePolicy({
        ...DEFAULT_NETWORK_POLICY,
      });
    } else {
      onChangePolicy({
        dnsPreset: 'quad9',
        dnsPrimary: '9.9.9.9',
        dnsSecondary: '149.112.112.112',
        dnsDotHostname: 'dns.quad9.net',
        dnsEncryptRequired: true,
        ports: {
          usbStorage: false,
          usbDataLocked: false,
          thunderbolt: false,
          sdCard: false,
          camera: false,
          microphone: false,
          bluetooth: false,
          wifi: false,
          nfc: false,
          ethernet: true,
          proximityShare: false,
        },
      });
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(generatedScript);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard failures
    }
  };

  const handleDownload = () => {
    triggerFileDownload(
      generatedScript,
      `kernyxa-dns-ports-${targetOs}.${scriptMeta.extension}`,
      scriptMeta.mimeType,
    );
  };

  const renderPortList = (items: typeof PORT_CONTROLS) => (
    <div className="divide-y divide-slate-200 dark:divide-slate-800">
      {items.map((item) => {
        const enabled = isPortEnabled(item.key);
        return (
          <div
            key={item.key}
            className="flex items-start justify-between gap-4 px-5 py-3.5 text-xs"
          >
            <div className="min-w-0 space-y-0.5">
              <div className="font-medium text-slate-900 dark:text-slate-100">
                {item.label}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {item.description}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                <span className="font-medium text-slate-600 dark:text-slate-300">Risque :</span>{' '}
                {item.riskWhenEnabled}
              </div>
              {item.caution && !enabled && (
                <div className="inline-flex items-center gap-1 pt-0.5 text-[11px] font-medium text-amber-600 dark:text-amber-400">
                  <AlertTriangle className="h-3 w-3 shrink-0" />
                  {item.caution}
                </div>
              )}
            </div>

            <button
              type="button"
              role="switch"
              aria-checked={enabled}
              aria-label={item.label}
              onClick={() => handleTogglePort(item.key)}
              className={`shrink-0 rounded-md border px-3 py-1.5 text-[11px] font-semibold transition-colors whitespace-nowrap ${
                enabled
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300'
                  : 'border-red-500/40 bg-red-500/10 text-red-700 hover:bg-red-500/15 dark:text-red-300'
              }`}
            >
              {enabled ? 'Activé' : 'Bloqué'}
            </button>
          </div>
        );
      })}
    </div>
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            DNS, USB & contrôle des ports
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Choisissez votre résolveur DNS chiffré (DoT/DoH) et activez ou bloquez les ports physiques et interfaces sans fil multi-OS.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex rounded-md bg-slate-100 p-1 text-xs dark:bg-slate-900">
            <button
              type="button"
              onClick={() => applyQuickProfile('standard')}
              className="rounded px-2.5 py-1 text-slate-600 hover:bg-white hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100 whitespace-nowrap"
            >
              Ouvert
            </button>
            <button
              type="button"
              onClick={() => applyQuickProfile('hardened')}
              className="rounded px-2.5 py-1 text-slate-600 hover:bg-white hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100 whitespace-nowrap"
            >
              Durci
            </button>
            <button
              type="button"
              onClick={() => applyQuickProfile('strict')}
              className="rounded px-2.5 py-1 text-slate-600 hover:bg-white hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100 whitespace-nowrap"
            >
              Strict
            </button>
          </div>
          <button
            type="button"
            onClick={() => void onSaveAndAudit(policy, targetOs)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
          >
            <Save className="h-3.5 w-3.5" />
            Enregistrer & tracer
          </button>
        </div>
      </div>

      {/* DNS Selection Section */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <ShieldCheck className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            Résolveur DNS & chiffrement (DoT / DoH)
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={policy.dnsEncryptRequired}
              disabled={policy.dnsPreset === 'system'}
              onChange={(e) =>
                onChangePolicy({ ...policy, dnsEncryptRequired: e.target.checked })
              }
              className="accent-blue-600"
            />
            Imposer DNS chiffré (DNS-over-TLS / DoH)
          </label>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {DNS_PRESETS.map((preset) => {
            const active = policy.dnsPreset === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => handleSelectPreset(preset.id)}
                className={`rounded-md border p-3 text-left transition-colors ${
                  active
                    ? 'border-blue-600 bg-blue-600/[0.07] dark:border-blue-500 dark:bg-blue-500/10'
                    : 'border-slate-200 hover:border-slate-300 hover:bg-slate-50 dark:border-slate-800 dark:hover:border-slate-700 dark:hover:bg-slate-800/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
                  <span>{preset.label}</span>
                  {active && <Check className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />}
                </div>
                <p className="mt-1 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
                  {preset.description}
                </p>
                {preset.primary && (
                  <div className="mt-1.5 font-mono text-[10px] text-slate-600 dark:text-slate-400">
                    {preset.primary} · {preset.dotHostname}
                  </div>
                )}
              </button>
            );
          })}
        </div>

        {policy.dnsPreset === 'custom' && (
          <div className="grid grid-cols-1 gap-3 border-t border-slate-200 pt-4 sm:grid-cols-3 text-xs dark:border-slate-800">
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">DNS primaire (IPv4/IPv6)</span>
              <input
                type="text"
                value={policy.dnsPrimary}
                onChange={(e) => onChangePolicy({ ...policy, dnsPrimary: e.target.value })}
                placeholder="ex. 10.0.0.53"
                className={`w-full rounded-md border bg-white px-3 py-2 font-mono text-slate-900 dark:bg-slate-950 dark:text-slate-100 ${
                  primaryInvalid
                    ? 'border-red-500'
                    : 'border-slate-200 dark:border-slate-700'
                }`}
              />
              {primaryInvalid && (
                <span className="text-[11px] text-red-600 dark:text-red-400">
                  Adresse IP invalide.
                </span>
              )}
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">DNS secondaire (optionnel)</span>
              <input
                type="text"
                value={policy.dnsSecondary}
                onChange={(e) => onChangePolicy({ ...policy, dnsSecondary: e.target.value })}
                placeholder="ex. 10.0.0.54"
                className={`w-full rounded-md border bg-white px-3 py-2 font-mono text-slate-900 dark:bg-slate-950 dark:text-slate-100 ${
                  secondaryInvalid
                    ? 'border-red-500'
                    : 'border-slate-200 dark:border-slate-700'
                }`}
              />
              {secondaryInvalid && (
                <span className="text-[11px] text-red-600 dark:text-red-400">
                  Adresse IP invalide.
                </span>
              )}
            </label>
            <label className="space-y-1">
              <span className="text-slate-600 dark:text-slate-400">Hôte DoT (TLS, optionnel)</span>
              <input
                type="text"
                value={policy.dnsDotHostname}
                onChange={(e) => onChangePolicy({ ...policy, dnsDotHostname: e.target.value })}
                placeholder="ex. dns.entreprise.local"
                className={`w-full rounded-md border bg-white px-3 py-2 font-mono text-slate-900 dark:bg-slate-950 dark:text-slate-100 ${
                  dotInvalid ? 'border-red-500' : 'border-slate-200 dark:border-slate-700'
                }`}
              />
              {dotInvalid && (
                <span className="text-[11px] text-red-600 dark:text-red-400">
                  Nom de domaine invalide.
                </span>
              )}
            </label>
          </div>
        )}

        {activePreset && policy.dnsPreset !== 'custom' && policy.dnsPreset !== 'system' && (
          <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
            Primaire : {activePreset.primary} · Secondaire : {activePreset.secondary} · DoT :{' '}
            {activePreset.dotHostname}
          </div>
        )}
      </section>

      {/* Physical & Wireless Port Switches */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Usb className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              Ports physiques & périphériques
            </div>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              {physicalPorts.filter((p) => !isPortEnabled(p.key)).length}/{physicalPorts.length} bloqué(s)
            </span>
          </div>
          {renderPortList(physicalPorts)}
        </section>

        <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              <Wifi className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              Ports sans fil & interfaces non physiques
            </div>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              {wirelessPorts.filter((p) => !isPortEnabled(p.key)).length}/{wirelessPorts.length} bloqué(s)
            </span>
          </div>
          {renderPortList(wirelessPorts)}
        </section>
      </div>

      {/* Live Multi-OS Script / Profile Generator */}
      <section className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap rounded-md bg-slate-100 p-1 dark:bg-slate-900">
              {TARGET_OS_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setTargetOs(tab.id)}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    targetOs === tab.id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <span className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              {blockedCount} port(s) bloqué(s)
            </span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                  Copié
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copier
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Télécharger {scriptMeta.extension === 'mobileconfig' ? '.mobileconfig' : `.${scriptMeta.extension}`}
            </button>
          </div>
        </div>

        <pre className="max-h-[420px] overflow-auto bg-[#0b0f14] p-4 font-mono text-xs leading-relaxed text-slate-200">
          <code>{generatedScript}</code>
        </pre>
      </section>
    </div>
  );
};
