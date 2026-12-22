import type {
  AppState,
  ManagedHost,
  SecurityFramework,
  SecurityRule,
  SnapshotEntry,
} from '../types';

export const SEED_FRAMEWORKS: SecurityFramework[] = [
  {
    id: 'fw-cis-linux',
    code: 'CIS-LNX-2.0',
    name: 'CIS Benchmarks — Linux & Conteneurs',
    family: 'CIS',
    version: '2.0.1',
    publisher: 'Center for Internet Security',
    description:
      'Contrôles de durcissement Niveau 1 et Niveau 2 pour serveurs Debian/Ubuntu, RHEL/Rocky, Arch et moteur Docker.',
    defaultOsTargets: ['linux-debian', 'linux-rhel', 'linux-arch', 'containers'],
    sourceFormat: 'built-in',
    updatedAt: '2026-11-12',
  },
  {
    id: 'fw-anssi-bp028',
    code: 'ANSSI-BP028',
    name: 'ANSSI — Recommandations Linux & Windows',
    family: 'ANSSI',
    version: 'BP-028 v2.0',
    publisher: 'ANSSI (France)',
    description:
      'Guide de recommandations de sécurité relatives à un système GNU/Linux et postes/serveurs Windows durcis.',
    defaultOsTargets: ['linux-debian', 'linux-rhel', 'windows-client', 'windows-server'],
    sourceFormat: 'built-in',
    updatedAt: '2026-10-28',
  },
  {
    id: 'fw-nist-80053',
    code: 'NIST-800-53',
    name: 'NIST SP 800-53 Rev. 5 — Multi-OS',
    family: 'NIST',
    version: 'Rev. 5',
    publisher: 'National Institute of Standards and Technology',
    description:
      'Contrôles techniques de configuration, contrôle d’accès, chiffrement et journalisation couvrant Linux, Windows et macOS.',
    defaultOsTargets: ['linux-debian', 'windows-server', 'macos', 'containers'],
    sourceFormat: 'built-in',
    updatedAt: '2026-11-04',
  },
  {
    id: 'fw-disa-stig',
    code: 'DISA-STIG-MAC',
    name: 'DISA STIG — Postes macOS & Windows Server',
    family: 'DISA_STIG',
    version: 'V3R2',
    publisher: 'Defense Information Systems Agency',
    description:
      'Exigences renforcées pour environnements sensibles : pare-feu applicatif, chiffrement disque et verrouillage de session.',
    defaultOsTargets: ['macos', 'windows-server'],
    sourceFormat: 'built-in',
    updatedAt: '2026-09-19',
  },
];

export const SEED_RULES: SecurityRule[] = [
  // CIS Benchmarks
  {
    id: 'rule-cis-ssh-root',
    code: 'CIS-5.2.10',
    frameworkId: 'fw-cis-linux',
    title: 'Désactiver la connexion SSH directe en root',
    category: 'Accès & SSH',
    criticality: 'critical',
    osTargets: ['linux-debian', 'linux-rhel', 'linux-arch'],
    description:
      'Empêche toute authentification SSH directe sur le compte super-utilisateur root afin d’imposer une élévation tracée via sudo.',
    riskDescription:
      'Une connexion root directe expose le système aux attaques par force brute sur un identifiant connu et supprime l’imputabilité individuelle.',
    potentialImpact:
      'Les scripts d’administration historiques utilisant root@host cesseront de fonctionner. Vérifier qu’un compte admin sudo est actif avant application.',
    applyCommand:
      "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload sshd",
    verifyCommand: "sshd -T | grep -i '^permitrootlogin no$'",
    rollbackCommand:
      "sed -i 's/^PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && systemctl reload sshd",
    expectedValue: 'permitrootlogin no',
    configPath: '/etc/ssh/sshd_config',
    status: 'compliant',
    lastCheckedAt: '2026-12-20T09:14:00Z',
    lastObservedValue: 'permitrootlogin no',
    references: ['CIS Linux 5.2.10', 'ANSSI-R30'],
  },
  {
    id: 'rule-cis-ssh-passwd',
    code: 'CIS-5.2.12',
    frameworkId: 'fw-cis-linux',
    title: 'Désactiver l’authentification SSH par mot de passe',
    category: 'Accès & SSH',
    criticality: 'critical',
    osTargets: ['linux-debian', 'linux-rhel', 'linux-arch', 'macos'],
    description:
      'Force l’authentification SSH par clé asymétrique (Ed25519 ou RSA >= 3072 bits) uniquement.',
    riskDescription:
      'Les mots de passe exposent le démon SSH au bourrage d’identifiants et aux attaques par dictionnaire.',
    potentialImpact:
      'Verrouillage potentiel des administrateurs n’ayant pas déployé leur clé publique dans authorized_keys.',
    applyCommand:
      "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' > /etc/ssh/sshd_config.d/01-hardening.conf && sshd -t && systemctl reload sshd",
    verifyCommand: "sshd -T | grep -i '^passwordauthentication no$'",
    rollbackCommand:
      'rm -f /etc/ssh/sshd_config.d/01-hardening.conf && systemctl reload sshd',
    expectedValue: 'passwordauthentication no',
    configPath: '/etc/ssh/sshd_config.d/01-hardening.conf',
    status: 'non_compliant',
    lastCheckedAt: '2026-12-20T09:14:00Z',
    lastObservedValue: 'passwordauthentication yes',
    destructive: true,
    references: ['CIS 5.2.12'],
  },
  {
    id: 'rule-cis-sysctl-ipfwd',
    code: 'CIS-3.1.1',
    frameworkId: 'fw-cis-linux',
    title: 'Désactiver le routage IP (ip_forward)',
    category: 'Noyau & sysctl',
    criticality: 'medium',
    osTargets: ['linux-debian', 'linux-rhel', 'linux-arch'],
    description:
      'Empêche l’hôte de relayer des paquets IP entre différentes interfaces réseau lorsqu’il n’agit pas comme routeur.',
    riskDescription:
      'Un hôte compromis pourrait être utilisé comme pivot réseau pour atteindre des sous-réseaux isolés.',
    potentialImpact:
      'Incompatible avec les nœuds Docker/Kubernetes ou VPN nécessitant le transfert IP (prévoir dérogation documentée sur ces hôtes).',
    applyCommand:
      "printf 'net.ipv4.ip_forward = 0\\nnet.ipv6.conf.all.forwarding = 0\\n' > /etc/sysctl.d/90-disable-forward.conf && sysctl --system",
    verifyCommand: 'sysctl -n net.ipv4.ip_forward',
    rollbackCommand: 'rm -f /etc/sysctl.d/90-disable-forward.conf && sysctl --system',
    expectedValue: '0',
    configPath: '/etc/sysctl.d/90-disable-forward.conf',
    status: 'waived',
    lastCheckedAt: '2026-12-18T14:20:00Z',
    lastObservedValue: '1',
    waiver: {
      reason: 'Hôte hébergeant Docker Compose avec réseau bridge interne nécessitant le NAT.',
      approvedBy: 'C. Laurent (Admin Sys)',
      createdAt: '2026-09-15',
      expiresAt: '2026-12-01', // Intentionally expired to showcase overdue review alert!
      compensatingControl: 'Filtrage strict nftables sur la chaîne FORWARD + VLAN isolé.',
    },
    references: ['CIS 3.1.1'],
  },
  {
    id: 'rule-cis-ufw-default',
    code: 'CIS-3.5.1.3',
    frameworkId: 'fw-cis-linux',
    title: 'Politique pare-feu par défaut en refus entrant',
    category: 'Pare-feu & Réseau',
    criticality: 'high',
    osTargets: ['linux-debian', 'linux-arch'],
    description:
      'Configure le pare-feu local (UFW/nftables) pour bloquer tout trafic entrant non explicitement autorisé.',
    riskDescription:
      'Tout nouveau service démarré sur l’hôte devient immédiatement accessible sur le réseau local ou public.',
    potentialImpact:
      'Risque de coupure SSH si la règle d’autorisation SSH n’est pas ajoutée avant activation.',
    applyCommand: 'ufw allow OpenSSH && ufw default deny incoming && ufw default allow outgoing && ufw --force enable',
    verifyCommand: 'ufw status verbose | grep -i "default: deny (incoming)"',
    rollbackCommand: 'ufw disable',
    expectedValue: 'deny (incoming)',
    configPath: '/etc/ufw/user.rules',
    status: 'compliant',
    lastCheckedAt: '2026-12-20T09:15:00Z',
    lastObservedValue: 'deny (incoming)',
    destructive: true,
    references: ['CIS 3.5.1.3'],
  },
  {
    id: 'rule-cis-docker-live',
    code: 'CIS-DKR-2.14',
    frameworkId: 'fw-cis-linux',
    title: 'Interdire l’escalade de privilèges conteneur (no-new-privileges)',
    category: 'Services & Conteneurs',
    criticality: 'high',
    osTargets: ['containers', 'linux-debian', 'linux-rhel'],
    description:
      'Active no-new-privileges par défaut dans le démon Docker pour empêcher les processus conteneurisés d’acquérir des privilèges via setuid/setgid.',
    riskDescription:
      'Une vulnérabilité applicative dans un conteneur peut permettre une élévation vers root au sein du namespace.',
    potentialImpact:
      'Certains anciens conteneurs utilisant su ou sudo en interne peuvent nécessiter un ajustement.',
    applyCommand:
      `python3 -c 'import json,pathlib; p=pathlib.Path("/etc/docker/daemon.json"); d=json.loads(p.read_text()) if p.exists() else {}; d["no-new-privileges"]=True; p.write_text(json.dumps(d,indent=2))' && systemctl reload docker`,
    verifyCommand: "docker info --format '{{.SecurityOptions}}'",
    rollbackCommand:
      `python3 -c 'import json,pathlib; p=pathlib.Path("/etc/docker/daemon.json"); d=json.loads(p.read_text()); d.pop("no-new-privileges",None); p.write_text(json.dumps(d,indent=2))' && systemctl reload docker`,
    expectedValue: 'name=no-new-privileges',
    configPath: '/etc/docker/daemon.json',
    status: 'partial',
    lastCheckedAt: '2026-12-19T16:40:00Z',
    lastObservedValue: 'activé sur 2/3 hôtes',
    references: ['CIS Docker Benchmark 2.14'],
  },

  // ANSSI
  {
    id: 'rule-anssi-r9-sysctl',
    code: 'ANSSI-R9',
    frameworkId: 'fw-anssi-bp028',
    title: 'Activer la protection noyau kptr_restrict et dmesg_restrict',
    category: 'Noyau & sysctl',
    criticality: 'high',
    osTargets: ['linux-debian', 'linux-rhel', 'linux-arch'],
    description:
      'Masque les pointeurs noyau exposés dans /proc et restreint la lecture du tampon dmesg aux utilisateurs privilégiés.',
    riskDescription:
      'Facilite la contournement de l’ASLR noyau et l’exploitation locale de privilèges par fuite d’adresses mémoire.',
    potentialImpact:
      'Les utilisateurs non root ne pourront plus exécuter dmesg directement lors du diagnostic.',
    applyCommand:
      "printf 'kernel.kptr_restrict = 2\\nkernel.dmesg_restrict = 1\\n' > /etc/sysctl.d/99-anssi-kernel.conf && sysctl --system",
    verifyCommand: 'sysctl kernel.kptr_restrict kernel.dmesg_restrict',
    rollbackCommand: 'rm -f /etc/sysctl.d/99-anssi-kernel.conf && sysctl --system',
    expectedValue: 'kptr_restrict = 2, dmesg_restrict = 1',
    configPath: '/etc/sysctl.d/99-anssi-kernel.conf',
    status: 'compliant',
    lastCheckedAt: '2026-12-20T09:16:00Z',
    lastObservedValue: 'kptr_restrict = 2, dmesg_restrict = 1',
    references: ['ANSSI BP-028 R9'],
  },
  {
    id: 'rule-anssi-r37-auditd',
    code: 'ANSSI-R37',
    frameworkId: 'fw-anssi-bp028',
    title: 'Activer la journalisation auditd sur les fichiers sensibles',
    category: 'Audit & Journalisation',
    criticality: 'critical',
    osTargets: ['linux-debian', 'linux-rhel'],
    description:
      'Surveille toute modification sur /etc/passwd, /etc/shadow, /etc/sudoers et la configuration SSH.',
    riskDescription:
      'Absence de piste d’audit exploitable en cas de compromission ou de création de compte persistant.',
    potentialImpact:
      'Légère augmentation des entrées disque et du volume de journaux dans /var/log/audit.',
    applyCommand:
      "printf '-w /etc/passwd -p wa -k identity\\n-w /etc/shadow -p wa -k identity\\n-w /etc/sudoers -p wa -k priv_esc\\n' > /etc/audit/rules.d/anssi-identity.rules && augenrules --load",
    verifyCommand: 'auditctl -l | grep -E "identity|priv_esc"',
    rollbackCommand: 'rm -f /etc/audit/rules.d/anssi-identity.rules && augenrules --load',
    expectedValue: 'règles identity et priv_esc chargées',
    configPath: '/etc/audit/rules.d/anssi-identity.rules',
    status: 'non_compliant',
    lastCheckedAt: '2026-12-19T11:02:00Z',
    lastObservedValue: 'aucune règle chargée',
    references: ['ANSSI BP-028 R37', 'CIS 4.1.4'],
  },
  {
    id: 'rule-anssi-win-smb1',
    code: 'ANSSI-WIN-SMB1',
    frameworkId: 'fw-anssi-bp028',
    title: 'Désactiver le protocole SMBv1 sur Windows',
    category: 'Pare-feu & Réseau',
    criticality: 'critical',
    osTargets: ['windows-client', 'windows-server'],
    description:
      'Supprime le protocole obsolète SMBv1 vulnérable aux attaques de mouvement latéral (ex. EternalBlue).',
    riskDescription:
      'Exposition critique aux rançongiciels et à l’exécution de code à distance sur le réseau interne.',
    potentialImpact:
      'Incompatibilité avec des imprimantes ou NAS très anciens ne supportant pas SMBv2/v3.',
    applyCommand:
      'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart; Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force',
    verifyCommand: '(Get-SmbServerConfiguration).EnableSMB1Protocol',
    rollbackCommand:
      'Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -All -NoRestart; Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force',
    expectedValue: 'False',
    configPath: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
    status: 'compliant',
    lastCheckedAt: '2026-12-20T08:45:00Z',
    lastObservedValue: 'False',
    requiresReboot: true,
    references: ['ANSSI Recommandations Windows'],
  },
  {
    id: 'rule-anssi-win-pslog',
    code: 'ANSSI-WIN-PSLOG',
    frameworkId: 'fw-anssi-bp028',
    title: 'Activer la journalisation Script Block PowerShell',
    category: 'Audit & Journalisation',
    criticality: 'high',
    osTargets: ['windows-client', 'windows-server'],
    description:
      'Enregistre le contenu complet des blocs de script PowerShell exécutés (y compris désobfusqués) dans le journal d’événements.',
    riskDescription:
      'Sans journalisation approfondie, les attaques sans fichier (fileless) passent inaperçues.',
    potentialImpact:
      'Augmentation modérée de la taille du journal Microsoft-Windows-PowerShell/Operational.',
    applyCommand:
      "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord",
    verifyCommand:
      "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name 'EnableScriptBlockLogging').EnableScriptBlockLogging",
    rollbackCommand:
      "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name 'EnableScriptBlockLogging' -ErrorAction SilentlyContinue",
    expectedValue: '1',
    configPath: 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging',
    status: 'non_compliant',
    lastCheckedAt: '2026-12-19T18:10:00Z',
    lastObservedValue: 'non configuré',
    references: ['ANSSI Windows', 'NIST AU-3'],
  },

  // NIST SP 800-53
  {
    id: 'rule-nist-ac-7',
    code: 'NIST-AC-7',
    frameworkId: 'fw-nist-80053',
    title: 'Verrouillage de compte après 5 échecs d’authentification',
    category: 'Comptes & Authentification',
    criticality: 'high',
    osTargets: ['linux-debian', 'linux-rhel', 'windows-client', 'windows-server'],
    description:
      'Limite les tentatives d’authentification consécutives échouées à 5 avant verrouillage temporaire (15 minutes).',
    riskDescription:
      'Permet les attaques par devinette de mot de passe hors ligne ou en ligne sans blocage.',
    potentialImpact:
      'Risque mineur de déni de service sur un compte nommé en cas de tentatives malveillantes répétées.',
    applyCommand:
      'net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15',
    verifyCommand: 'net accounts | findstr /I "lockout"',
    rollbackCommand: 'net accounts /lockoutthreshold:0',
    expectedValue: 'Seuil 5 / Durée 15 min',
    configPath: 'PAM faillock.conf / Local Security Policy',
    status: 'partial',
    lastCheckedAt: '2026-12-20T07:50:00Z',
    lastObservedValue: 'Linux conforme, Windows seuil à 10',
    references: ['NIST SP 800-53 AC-7', 'CIS 5.4.2'],
  },
  {
    id: 'rule-nist-sc-28',
    code: 'NIST-SC-28',
    frameworkId: 'fw-nist-80053',
    title: 'Chiffrement intégral du disque au repos (FileVault / BitLocker / LUKS)',
    category: 'Système de fichiers & Chiffrement',
    criticality: 'critical',
    osTargets: ['macos', 'windows-client', 'linux-debian'],
    description:
      'Garantit que les données stockées sur les supports internes sont chiffrées au repos contre le vol physique.',
    riskDescription:
      'En cas de vol ou de perte d’un poste portable, toutes les clés locales, journaux et données sont lisibles en clair.',
    potentialImpact:
      'Sauvegarde obligatoire de la clé de récupération dans un coffre hors-ligne avant activation.',
    applyCommand: 'fdesetup enable -user $(stat -f %Su /dev/console)',
    verifyCommand: 'fdesetup status',
    rollbackCommand: 'fdesetup disable',
    expectedValue: 'FileVault is On.',
    configPath: 'Chiffrement volume système',
    status: 'compliant',
    lastCheckedAt: '2026-12-20T08:00:00Z',
    lastObservedValue: 'FileVault is On.',
    references: ['NIST SP 800-53 SC-28'],
  },
  {
    id: 'rule-nist-cm-7',
    code: 'NIST-CM-7',
    frameworkId: 'fw-nist-80053',
    title: 'Désactiver le démon Avahi / mDNS si non requis',
    category: 'Services & Conteneurs',
    criticality: 'low',
    osTargets: ['linux-debian', 'linux-rhel', 'linux-arch'],
    description:
      'Réduit la surface d’attaque réseau en désactivant la découverte automatique ZeroConf sur les serveurs.',
    riskDescription:
      'Diffuse le nom d’hôte et les services locaux en multicast sur le segment réseau.',
    potentialImpact:
      'Désactive la résolution de noms .local sur le segment réseau.',
    applyCommand: 'systemctl disable --now avahi-daemon.socket avahi-daemon.service',
    verifyCommand: 'systemctl is-enabled avahi-daemon.service 2>&1 || true',
    rollbackCommand: 'systemctl enable --now avahi-daemon.socket avahi-daemon.service',
    expectedValue: 'disabled',
    configPath: '/etc/avahi/avahi-daemon.conf',
    status: 'not_assessed',
    references: ['NIST SP 800-53 CM-7'],
  },
  {
    id: 'rule-nist-dkr-rootless',
    code: 'NIST-SC-39',
    frameworkId: 'fw-nist-80053',
    title: 'Limiter le socket Docker et interdire le montage en écriture dans les conteneurs',
    category: 'Services & Conteneurs',
    criticality: 'critical',
    osTargets: ['containers'],
    description:
      'Interdit d’exposer /var/run/docker.sock dans les conteneurs applicatifs et force des permissions 660 sur le socket hôte.',
    riskDescription:
      'Le montage du socket Docker équivaut à accorder un accès root complet à la machine hôte.',
    potentialImpact:
      'Les orchestrateurs ou reverse-proxies lisant Docker API doivent passer par un socket-proxy en lecture seule.',
    applyCommand:
      'chmod 660 /var/run/docker.sock && chown root:docker /var/run/docker.sock',
    verifyCommand: 'stat -c "%a %U:%G" /var/run/docker.sock',
    rollbackCommand: 'echo "Aucune régression automatique recommandée sur les permissions socket"',
    expectedValue: '660 root:docker',
    configPath: '/var/run/docker.sock',
    status: 'compliant',
    lastCheckedAt: '2026-12-19T16:42:00Z',
    lastObservedValue: '660 root:docker',
    references: ['NIST SP 800-53 SC-39', 'CIS Docker 3.15'],
  },

  // DISA STIG
  {
    id: 'rule-stig-mac-fw',
    code: 'STIG-MAC-1020',
    frameworkId: 'fw-disa-stig',
    title: 'Activer le pare-feu applicatif macOS et le mode furtif',
    category: 'Pare-feu & Réseau',
    criticality: 'high',
    osTargets: ['macos'],
    description:
      'Active Application Layer Firewall (ALF) et empêche la réponse aux requêtes ICMP/ping non sollicitées.',
    riskDescription:
      'Un poste macOS exposé sur un réseau non fiable répond aux sondes de découverte et expose ses ports applicatifs.',
    potentialImpact:
      'Les connexions entrantes AirDrop ou partage de fichiers devront être explicitement autorisées.',
    applyCommand:
      '/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on && /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on',
    verifyCommand: '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate && /usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode',
    rollbackCommand:
      '/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode off',
    expectedValue: 'enabled / Stealth mode enabled',
    configPath: '/Library/Preferences/com.apple.alf.plist',
    status: 'compliant',
    lastCheckedAt: '2026-12-20T08:05:00Z',
    lastObservedValue: 'Firewall enabled, Stealth mode enabled',
    references: ['DISA STIG macOS V3R2'],
  },
  {
    id: 'rule-stig-mac-gk',
    code: 'STIG-MAC-1045',
    frameworkId: 'fw-disa-stig',
    title: 'Imposer Gatekeeper sur les applications signées',
    category: 'Politique système',
    criticality: 'high',
    osTargets: ['macos'],
    description:
      'Vérifie que macOS autorise uniquement l’exécution de logiciels issus de l’App Store ou de développeurs identifiés et notariés.',
    riskDescription:
      'Autoriser les sources arbitraires accroît fortement le risque d’exécution de malwares téléchargés.',
    potentialImpact:
      'Les binaires internes non signés nécessiteront une notarisation ou une approbation explicite.',
    applyCommand: 'spctl --master-enable',
    verifyCommand: 'spctl --status',
    rollbackCommand: 'echo "Rollback déconseillé : spctl --master-disable interdit hors lab"',
    expectedValue: 'assessments enabled',
    configPath: 'Politique Gatekeeper',
    status: 'waived',
    lastCheckedAt: '2026-12-17T10:00:00Z',
    lastObservedValue: 'exception binaire dev local',
    waiver: {
      reason: 'Exception temporaire pour signature locale de binaires de test Rust avant notarisation Apple.',
      approvedBy: 'M. Moreau (Responsable Sécu)',
      createdAt: '2026-11-28',
      expiresAt: '2027-01-02', // Expiring soon (< 15 days)!
      compensatingControl: 'Exécution cantonnée dans une VM macOS dédiée.',
    },
    references: ['DISA STIG macOS'],
  },
  {
    id: 'rule-stig-win-rdp-nla',
    code: 'STIG-WIN-RDP01',
    frameworkId: 'fw-disa-stig',
    title: 'Exiger l’authentification au niveau réseau (NLA) pour RDP',
    category: 'Accès & SSH',
    criticality: 'critical',
    osTargets: ['windows-server', 'windows-client'],
    description:
      'Oblige les clients Bureau à distance à s’authentifier avant d’établir une session graphique Windows.',
    riskDescription:
      'Sans NLA, l’écran de connexion RDP consomme des ressources serveur et expose la pile graphique aux failles pré-authentification.',
    potentialImpact:
      'Les clients RDP très anciens ne prenant pas en charge CredSSP/NLA seront refusés.',
    applyCommand:
      "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1 -Type DWord",
    verifyCommand:
      "(Get-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication').UserAuthentication",
    rollbackCommand:
      "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 0 -Type DWord",
    expectedValue: '1',
    configPath: 'HKLM\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp',
    status: 'non_compliant',
    lastCheckedAt: '2026-12-20T08:47:00Z',
    lastObservedValue: '0',
    references: ['DISA STIG Windows Server V3R2'],
  },
];

export const SEED_HOSTS: ManagedHost[] = [
  {
    id: 'host-srv-debian',
    name: 'srv-web-01',
    hostname: '10.24.10.14',
    osTarget: 'linux-debian',
    osVersion: 'Debian 12.8 Bookworm',
    connectionType: 'ssh',
    sshUser: 'opsadmin',
    sshPort: 2222,
    keyringAlias: 'keychain://kernyxa/srv-web-01-ed25519',
    lastScanAt: '2026-12-20T09:16:00Z',
    environment: 'Production',
  },
  {
    id: 'host-srv-rhel',
    name: 'app-core-02',
    hostname: '10.24.10.22',
    osTarget: 'linux-rhel',
    osVersion: 'Rocky Linux 9.4',
    connectionType: 'ssh',
    sshUser: 'secops',
    sshPort: 22,
    keyringAlias: 'keychain://kernyxa/app-core-02-ed25519',
    lastScanAt: '2026-12-19T16:42:00Z',
    environment: 'Production',
  },
  {
    id: 'host-win-srv',
    name: 'dc-ad-01',
    hostname: '10.24.20.10',
    osTarget: 'windows-server',
    osVersion: 'Windows Server 2022',
    connectionType: 'winrm',
    sshUser: 'svc_hardening',
    keyringAlias: 'keychain://kernyxa/dc-ad-01-winrm',
    lastScanAt: '2026-12-20T08:47:00Z',
    environment: 'Production',
  },
  {
    id: 'host-mac-local',
    name: 'macbook-admin',
    hostname: 'localhost',
    osTarget: 'macos',
    osVersion: 'macOS 15.2 Sequoia',
    connectionType: 'local',
    lastScanAt: '2026-12-20T08:05:00Z',
    environment: 'Poste admin',
  },
  {
    id: 'host-dkr-lab',
    name: 'docker-node-lab',
    hostname: '10.24.30.5',
    osTarget: 'containers',
    osVersion: 'Docker Engine 27.3 / Ubuntu 24.04',
    connectionType: 'ssh',
    sshUser: 'dockerops',
    sshPort: 22,
    keyringAlias: 'keychain://kernyxa/docker-lab',
    lastScanAt: '2026-12-19T16:40:00Z',
    environment: 'Lab',
  },
];

export const SEED_SNAPSHOTS: SnapshotEntry[] = [
  {
    id: 'snap-001',
    hostId: 'host-srv-debian',
    hostName: 'srv-web-01',
    osTarget: 'linux-debian',
    label: 'Avant durcissement SSH (CIS-5.2.10)',
    createdAt: '2026-12-20T09:12:41Z',
    filePath: '/etc/ssh/sshd_config',
    sha256: '8f3c2a9b4e11d7c02985af6c09d1122e73a4c9f8b2a190e1d44b8f12c9a6e301',
    ruleIds: ['rule-cis-ssh-root'],
    beforeContent: `# Configuration OpenSSH initiale
Port 2222
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication yes
MaxAuthTries 6
X11Forwarding yes`,
    afterContent: `# Configuration OpenSSH durcie (Kernyxa)
Port 2222
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication yes
MaxAuthTries 3
X11Forwarding no`,
  },
  {
    id: 'snap-002',
    hostId: 'host-srv-debian',
    hostName: 'srv-web-01',
    osTarget: 'linux-debian',
    label: 'Paramètres noyau ANSSI-R9',
    createdAt: '2026-12-20T09:15:52Z',
    filePath: '/etc/sysctl.d/99-anssi-kernel.conf',
    sha256: '4d91a0e762b5c813f2084b9d1c3e5a7f90b24d6e8a1c3f5b7d9e0a2c4f6b8d12',
    ruleIds: ['rule-anssi-r9-sysctl'],
    beforeContent: `# Valeurs noyau par défaut
kernel.kptr_restrict = 0
kernel.dmesg_restrict = 0
net.ipv4.conf.all.rp_filter = 1`,
    afterContent: `# Valeurs noyau ANSSI BP-028 R9
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
net.ipv4.conf.all.rp_filter = 1`,
  },
  {
    id: 'snap-003',
    hostId: 'host-mac-local',
    hostName: 'macbook-admin',
    osTarget: 'macos',
    label: 'Pare-feu applicatif macOS (STIG-MAC-1020)',
    createdAt: '2026-12-20T08:04:10Z',
    filePath: '/Library/Preferences/com.apple.alf.plist',
    sha256: 'b12e4f8c09d3a6e7c5b2a1f4d8e9c0a3b7d2f5e8a1c4b6d9e2f0a3c5d7b9e1f4',
    ruleIds: ['rule-stig-mac-fw'],
    beforeContent: `globalstate = 0
stealthenabled = 0
allowsignedenabled = 1`,
    afterContent: `globalstate = 1
stealthenabled = 1
allowsignedenabled = 1`,
  },
];

export const DEFAULT_SETTINGS: AppState['settings'] = {
  theme: 'dark',
  operatorName: 'opérateur.local',
  enforceDryRun: true,
  requireElevationConfirm: true,
  ollama: {
    enabled: false,
    baseUrl: 'http://127.0.0.1:11434',
    model: 'llama3.1:8b',
    timeoutSec: 30,
  },
};

export function createInitialSeedBase(): Omit<AppState, 'auditLogs'> {
  return {
    version: 1,
    frameworks: SEED_FRAMEWORKS,
    rules: SEED_RULES,
    hosts: SEED_HOSTS,
    snapshots: SEED_SNAPSHOTS,
    selectedScriptRuleIds: ['rule-cis-ssh-root', 'rule-cis-ssh-passwd', 'rule-anssi-r9-sysctl'],
    settings: DEFAULT_SETTINGS,
  };
}
