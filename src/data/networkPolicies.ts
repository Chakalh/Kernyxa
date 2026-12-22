import type { DnsPresetId, NetworkPortPolicy, PortPolicyKey } from '../types';

export interface DnsPresetDef {
  id: DnsPresetId;
  label: string;
  description: string;
  primary: string;
  secondary: string;
  dotHostname: string;
  dohUrl: string;
}

export const DNS_PRESETS: DnsPresetDef[] = [
  {
    id: 'system',
    label: 'Système / DHCP',
    description: 'Conserve les serveurs DNS attribués automatiquement par le réseau.',
    primary: '',
    secondary: '',
    dotHostname: '',
    dohUrl: '',
  },
  {
    id: 'quad9',
    label: 'Quad9 (Sécurité)',
    description: 'Blocage des domaines malveillants, DNSSEC et DNS-over-TLS sans logs.',
    primary: '9.9.9.9',
    secondary: '149.112.112.112',
    dotHostname: 'dns.quad9.net',
    dohUrl: 'https://dns.quad9.net/dns-query',
  },
  {
    id: 'cloudflare',
    label: 'Cloudflare Anti-Malware',
    description: 'Résolveur 1.1.1.2 filtrant malwares et phishing avec latence réduite.',
    primary: '1.1.1.2',
    secondary: '1.0.0.2',
    dotHostname: 'security.cloudflare-dns.com',
    dohUrl: 'https://security.cloudflare-dns.com/dns-query',
  },
  {
    id: 'mullvad',
    label: 'Mullvad DNS',
    description: 'Orienté confidentialité stricte, sans journalisation ni filtrage commercial.',
    primary: '194.242.2.2',
    secondary: '194.242.2.3',
    dotHostname: 'dns.mullvad.net',
    dohUrl: 'https://dns.mullvad.net/dns-query',
  },
  {
    id: 'adguard',
    label: 'AdGuard DNS',
    description: 'Blocage des publicités, traceurs tiers et domaines de télémétrie.',
    primary: '94.140.14.14',
    secondary: '94.140.15.15',
    dotHostname: 'dns.adguard-dns.com',
    dohUrl: 'https://dns.adguard-dns.com/dns-query',
  },
  {
    id: 'custom',
    label: 'Personnalisé',
    description: 'Renseignez vos propres résolveurs internes (AD, Unbound, Pi-hole) et DoT.',
    primary: '',
    secondary: '',
    dotHostname: '',
    dohUrl: '',
  },
];

export interface PortControlDef {
  key: PortPolicyKey;
  group: 'physical' | 'wireless';
  label: string;
  description: string;
  riskWhenEnabled: string;
  caution?: string;
}

export const PORT_CONTROLS: PortControlDef[] = [
  {
    key: 'usbStorage',
    group: 'physical',
    label: 'Stockage USB (clés, disques externes)',
    description: 'Autorise ou bloque le montage des périphériques de stockage de masse USB.',
    riskWhenEnabled: 'Vecteur d’exfiltration de données et de malwares amovibles (BadUSB).',
  },
  {
    key: 'usbDataLocked',
    group: 'physical',
    label: 'USB données verrouillé / Débogage ADB',
    description: 'Autorise ou coupe l’accès data USB écran verrouillé (iOS) et ADB (Android).',
    riskWhenEnabled: 'Expose le terminal aux extractions forensiques et injections filaires.',
  },
  {
    key: 'thunderbolt',
    group: 'physical',
    label: 'Ports Thunderbolt / PCIe externe',
    description: 'Contrôle l’exposition DMA via Thunderbolt, USB4 et stations d’accueil PCIe.',
    riskWhenEnabled: 'Risque d’attaques DMA (accès mémoire direct) en cas d’accès physique.',
  },
  {
    key: 'sdCard',
    group: 'physical',
    label: 'Lecteur carte SD / média amovible',
    description: 'Active ou désactive les lecteurs de cartes mémoire intégrés.',
    riskWhenEnabled: 'Exposition aux fichiers non contrôlés et fuite de données hors chiffrement.',
  },
  {
    key: 'camera',
    group: 'physical',
    label: 'Caméra intégrée',
    description: 'Autorise ou désactive le pilote webcam / caméra système.',
    riskWhenEnabled: 'Risque de capture vidéo involontaire sur postes sensibles.',
  },
  {
    key: 'microphone',
    group: 'physical',
    label: 'Microphone intégré & entrées audio',
    description: 'Autorise ou coupe l’accès système au micro et la capture audio locale.',
    riskWhenEnabled: 'Risque d’écoute clandestine ou de fuite sonore lors de réunions sensibles.',
  },
  {
    key: 'bluetooth',
    group: 'wireless',
    label: 'Bluetooth & scan BLE',
    description: 'Active ou désactive les contrôleurs radio Bluetooth et le scan continu.',
    riskWhenEnabled: 'Surface d’attaque radio de proximité et pistage passif via balises BLE.',
  },
  {
    key: 'wifi',
    group: 'wireless',
    label: 'Wi-Fi / Réseau sans fil',
    description: 'Contrôle l’interface sans fil 802.11 sur postes fixes, serveurs ou mobiles.',
    riskWhenEnabled: 'Exposition aux points d’accès hostiles (Evil Twin) sur serveurs filaires.',
    caution: 'Ne pas désactiver si votre seul accès réseau repose sur le Wi-Fi.',
  },
  {
    key: 'nfc',
    group: 'wireless',
    label: 'NFC (sans contact)',
    description: 'Active ou bloque le module NFC sur terminaux mobiles et PC compatibles.',
    riskWhenEnabled: 'Interaction involontaire avec des tags NFC malveillants à courte portée.',
  },
  {
    key: 'ethernet',
    group: 'wireless',
    label: 'Ethernet filaire (RJ45)',
    description: 'Maintient ou désactive les ports réseau filaires Ethernet.',
    riskWhenEnabled: 'Accès physique au LAN interne si des prises murales sont exposées.',
    caution: 'Couper Ethernet interrompt toute session SSH / WinRM filaire.',
  },
  {
    key: 'proximityShare',
    group: 'wireless',
    label: 'AirDrop, mDNS & partage de proximité',
    description: 'Autorise ou désactive la découverte locale (Avahi/mDNS, AirDrop, Nearby Share).',
    riskWhenEnabled: 'Diffuse l’identité de la machine et facilite l’envoi de fichiers non sollicités.',
  },
];

export const DEFAULT_NETWORK_POLICY: NetworkPortPolicy = {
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
    camera: true,
    microphone: true,
    bluetooth: false,
    wifi: true,
    nfc: false,
    ethernet: true,
    proximityShare: false,
  },
};

export function isValidIpv4OrIpv6(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  const ipv4 =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const ipv6 = /^[0-9a-fA-F:]{2,39}$/;
  return ipv4.test(v) || (v.includes(':') && ipv6.test(v));
}

export function isValidHostname(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  return /^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$/.test(
    v,
  );
}
