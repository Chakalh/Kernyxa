export interface ImportTemplate {
  id: string;
  label: string;
  format: 'yaml' | 'json';
  description: string;
  content: string;
}

export const IMPORT_TEMPLATES: ImportTemplate[] = [
  {
    id: 'tpl-cis-ubuntu-yaml',
    label: 'CIS Ubuntu 22.04 (YAML)',
    format: 'yaml',
    description: '4 règles SSH, noyau & permissions avec cibles Linux Debian/Ubuntu.',
    content: `framework:
  code: CIS-UBUNTU-22
  name: CIS Ubuntu Linux 22.04 LTS Benchmark
  family: CIS
  version: "2.0.0"
  publisher: Center for Internet Security
  description: Profil Niveau 1 Serveur pour Ubuntu 22.04 LTS.
  defaultOsTargets:
    - linux-debian
rules:
  - code: CIS-UBU-1.1.2
    title: Monter /tmp avec nodev, nosuid et noexec
    category: Système de fichiers & Chiffrement
    criticality: high
    osTargets:
      - linux-debian
      - linux-rhel
    description: Restreint l'exécution de binaires et la création de fichiers spéciaux dans /tmp.
    riskDescription: Un attaquant local peut exécuter une charge utile déposée dans /tmp.
    potentialImpact: Certains installateurs déposant des scripts exécutables dans /tmp doivent utiliser TMPDIR.
    applyCommand: "mount -o remount,nodev,nosuid,noexec /tmp"
    verifyCommand: "findmnt -nk /tmp | grep -E 'nodev.*nosuid.*noexec'"
    rollbackCommand: "mount -o remount,exec /tmp"
    expectedValue: nodev,nosuid,noexec
    configPath: /etc/fstab
    status: non_compliant
  - code: CIS-UBU-5.2.4
    title: Définir MaxAuthTries à 3 dans sshd_config
    category: Accès & SSH
    criticality: medium
    osTargets:
      - linux-debian
      - linux-rhel
      - linux-arch
    description: Limite le nombre de tentatives d'authentification par connexion SSH.
    riskDescription: Réduit l'efficacité des attaques par devinette de clés ou mots de passe.
    potentialImpact: Les agents SSH proposant de nombreuses clés peuvent échouer si IdentitiesOnly n'est pas défini.
    applyCommand: "sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config && systemctl reload sshd"
    verifyCommand: "sshd -T | grep -i '^maxauthtries 3$'"
    rollbackCommand: "sed -i 's/^MaxAuthTries.*/MaxAuthTries 6/' /etc/ssh/sshd_config && systemctl reload sshd"
    expectedValue: maxauthtries 3
    configPath: /etc/ssh/sshd_config
    status: compliant
  - code: CIS-UBU-3.3.1
    title: Activer TCP SYN Cookies contre les attaques SYN flood
    category: Noyau & sysctl
    criticality: medium
    osTargets:
      - linux-debian
      - linux-rhel
      - linux-arch
    description: Protège la file d'attente TCP contre l'épuisement par rafales SYN.
    riskDescription: Indisponibilité réseau du service exposé sous saturation.
    potentialImpact: Aucun impact fonctionnel en charge normale.
    applyCommand: "sysctl -w net.ipv4.tcp_syncookies=1"
    verifyCommand: "sysctl -n net.ipv4.tcp_syncookies"
    rollbackCommand: "sysctl -w net.ipv4.tcp_syncookies=0"
    expectedValue: "1"
    configPath: /etc/sysctl.d/90-syncookies.conf
    status: not_assessed
`,
  },
  {
    id: 'tpl-anssi-win-json',
    label: 'ANSSI Windows 11 (JSON)',
    format: 'json',
    description: '3 contrôles PowerShell Defender, LAPS et WinRM HTTPS.',
    content: JSON.stringify(
      {
        framework: {
          code: 'ANSSI-WIN11-SEC',
          name: 'ANSSI — Durcissement Postes Windows 11',
          family: 'ANSSI',
          version: '1.4',
          publisher: 'ANSSI',
          description: 'Contrôles recommandés pour postes de travail Windows 11 Pro/Enterprise.',
          defaultOsTargets: ['windows-client'],
        },
        rules: [
          {
            code: 'ANSSI-W11-DEF01',
            title: 'Activer la protection temps réel Microsoft Defender',
            category: 'Politique système',
            criticality: 'critical',
            osTargets: ['windows-client', 'windows-server'],
            description: 'Vérifie que l’analyse en temps réel et la surveillance de comportement sont actives.',
            riskDescription: 'Exécution immédiate de charges malveillantes connues sans détection.',
            potentialImpact: 'Légère sollicitation CPU lors de la compilation ou d’archives volumineuses.',
            applyCommand: 'Set-MpPreference -DisableRealtimeMonitoring $false',
            verifyCommand: '(Get-MpPreference).DisableRealtimeMonitoring',
            rollbackCommand: 'Set-MpPreference -DisableRealtimeMonitoring $false # Rollback désactivé par politique',
            expectedValue: 'False',
            status: 'compliant',
          },
          {
            code: 'ANSSI-W11-LLMNR',
            title: 'Désactiver LLMNR pour limiter l’empoisonnement de nom',
            category: 'Pare-feu & Réseau',
            criticality: 'high',
            osTargets: ['windows-client', 'windows-server'],
            description: 'Empêche le repli vers LLMNR en multicast lors d’un échec de résolution DNS.',
            riskDescription: 'Exposition aux attaques de vol de condensats NTLMv2 (type Responder).',
            potentialImpact: 'Aucun impact sur les réseaux disposant d’un DNS interne fiable.',
            applyCommand:
              "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name 'EnableMulticast' -Value 0 -Type DWord",
            verifyCommand:
              "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name 'EnableMulticast').EnableMulticast",
            rollbackCommand:
              "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name 'EnableMulticast' -Value 1 -Type DWord",
            expectedValue: '0',
            status: 'non_compliant',
          },
          {
            code: 'ANSSI-W11-PSV2',
            title: 'Désactiver le moteur PowerShell v2 obsolète',
            category: 'Politique système',
            criticality: 'high',
            osTargets: ['windows-client', 'windows-server'],
            description: 'Empêche les attaques par rétrogradation (downgrade) contournant la journalisation Script Block.',
            riskDescription: 'Contournement de l’AMSI et des journaux d’audit PowerShell modernes.',
            potentialImpact: 'Scripts hérités dépendant explicitement de .NET Framework 2.0 uniquement.',
            applyCommand: 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart',
            verifyCommand: '(Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root).State',
            rollbackCommand: 'Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart',
            expectedValue: 'Disabled',
            status: 'not_assessed',
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: 'tpl-nist-containers-yaml',
    label: 'NIST Conteneurs (YAML)',
    format: 'yaml',
    description: '2 règles de sécurité runtime Docker/OCI associées aux conteneurs.',
    content: `framework:
  code: NIST-800-190
  name: NIST SP 800-190 — Sécurité Conteneurs
  family: NIST
  version: "1.0"
  publisher: NIST
  description: Guide de sécurité des applications conteneurisées et moteurs d'exécution OCI.
  defaultOsTargets:
    - containers
rules:
  - code: NIST-CNT-4.1
    title: Interdire les conteneurs en mode privilégié
    category: Services & Conteneurs
    criticality: critical
    osTargets:
      - containers
    description: Audit et blocage du drapeau --privileged sur les charges applicatives.
    riskDescription: Un conteneur privilégié peut accéder directement aux périphériques noyau de l'hôte.
    potentialImpact: Les conteneurs d'infrastructure réseau bas niveau doivent déclarer uniquement les capabilities requises.
    applyCommand: "docker ps -q | xargs -r docker inspect --format '{{.Name}} {{.HostConfig.Privileged}}'"
    verifyCommand: "docker ps -q | xargs -r docker inspect --format '{{.HostConfig.Privileged}}' | grep -qv true"
    rollbackCommand: "echo 'Aucun rollback requis (contrôle de gouvernance)'"
    expectedValue: "false"
    status: non_compliant
  - code: NIST-CNT-4.5
    title: Activer les profils seccomp par défaut sur le démon Docker
    category: Services & Conteneurs
    criticality: high
    osTargets:
      - containers
      - linux-debian
    description: Filtre les appels système dangereux depuis l'espace utilisateur conteneurisé.
    riskDescription: Augmente fortement la surface d'attaque du noyau Linux partagé.
    potentialImpact: Aucun pour la grande majorité des charges web/API standard.
    applyCommand: "docker info --format '{{.SecurityOptions}}' | grep seccomp"
    verifyCommand: "docker info --format '{{.SecurityOptions}}' | grep -q 'name=seccomp'"
    rollbackCommand: "echo 'Ne pas désactiver seccomp en production'"
    expectedValue: name=seccomp
    status: compliant
`,
  },
  {
    id: 'tpl-mobile-android-ios-yaml',
    label: 'Android & iOS Mobiles (YAML)',
    format: 'yaml',
    description: '2 règles prêtes à importer pour Android (ADB) et iOS/iPadOS (.mobileconfig).',
    content: `framework:
  code: ANSSI-MOB-2026
  name: ANSSI — Terminaux Nomades Android & iOS
  family: ANSSI
  version: "1.2"
  publisher: ANSSI
  description: Recommandations de durcissement pour flotte mobile professionnelle gérée.
  defaultOsTargets:
    - android
    - ios
rules:
  - code: MOB-AND-BT01
    title: Désactiver le scan Bluetooth permanent en arrière-plan
    category: Pare-feu & Réseau
    criticality: medium
    osTargets:
      - android
    description: Limite la détection passive de balises Bluetooth et réduit la surface radio.
    riskDescription: Facilite le pistage physique et l'exploitation de piles Bluetooth vulnérables.
    potentialImpact: Aucun sur les périphériques audio appairés manuellement.
    applyCommand: "adb shell settings put global ble_scan_always_enabled 0"
    verifyCommand: "adb shell settings get global ble_scan_always_enabled"
    rollbackCommand: "adb shell settings put global ble_scan_always_enabled 1"
    expectedValue: "0"
    configPath: Settings.Global.ble_scan_always_enabled
    status: non_compliant
  - code: MOB-IOS-ICLOUD
    title: Interdire la sauvegarde iCloud non chiffrée et le partage AirDrop ouvert
    category: Système de fichiers & Chiffrement
    criticality: high
    osTargets:
      - ios
    description: Empêche la fuite de données professionnelles via les sauvegardes cloud grand public et AirDrop.
    riskDescription: Exposition de documents internes hors du périmètre supervisé.
    potentialImpact: Les sauvegardes locales doivent être chiffrées via MDM ou Finder.
    applyCommand: "mobileconfig: com.apple.applicationaccess { allowCloudBackup: false, allowAirDrop: false }"
    verifyCommand: "cfgutil get-profiles | grep -E 'allowCloudBackup|allowAirDrop'"
    rollbackCommand: "mdm-remove-payload --identifier fr.kernyxa.ios.cloud"
    expectedValue: "allowCloudBackup = false, allowAirDrop = false"
    configPath: "Payload: com.apple.applicationaccess"
    status: not_assessed
`,
  },
];
