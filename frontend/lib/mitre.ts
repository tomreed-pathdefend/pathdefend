export interface MitreTechnique {
  name: string;
  tactic: string;
  description: string;
}

// ATT&CK technique/sub-technique lookup — covers common K-12 / SMB attack patterns
export const MITRE_TECHNIQUES: Record<string, MitreTechnique> = {
  // Initial Access
  "T1566":     { name: "Phishing", tactic: "Initial Access", description: "Adversaries send phishing messages to gain access to victim systems." },
  "T1566.001": { name: "Spearphishing Attachment", tactic: "Initial Access", description: "Adversaries send spearphishing emails with a malicious attachment." },
  "T1566.002": { name: "Spearphishing Link", tactic: "Initial Access", description: "Adversaries send spearphishing emails with a malicious link." },
  "T1190":     { name: "Exploit Public-Facing Application", tactic: "Initial Access", description: "Adversaries exploit weaknesses in internet-facing software." },
  "T1133":     { name: "External Remote Services", tactic: "Initial Access", description: "Adversaries leverage external remote services (VPN, RDP, Citrix) to gain access." },
  "T1078":     { name: "Valid Accounts", tactic: "Initial Access / Persistence / Defense Evasion", description: "Adversaries use compromised credentials to gain access and maintain persistence." },
  "T1078.001": { name: "Default Accounts", tactic: "Initial Access / Persistence", description: "Adversaries use default credentials left on devices or software." },
  "T1078.002": { name: "Domain Accounts", tactic: "Initial Access / Persistence", description: "Adversaries use domain accounts to authenticate across multiple systems." },
  "T1078.003": { name: "Local Accounts", tactic: "Initial Access / Persistence", description: "Adversaries use local accounts to authenticate to a system." },
  "T1091":     { name: "Replication Through Removable Media", tactic: "Initial Access / Lateral Movement", description: "Adversaries spread malware via USB drives or other removable media." },
  "T1195":     { name: "Supply Chain Compromise", tactic: "Initial Access", description: "Adversaries manipulate software before delivery to the victim." },

  // Execution
  "T1059":     { name: "Command and Scripting Interpreter", tactic: "Execution", description: "Adversaries abuse command-line interfaces to execute commands." },
  "T1059.001": { name: "PowerShell", tactic: "Execution", description: "Adversaries abuse PowerShell for execution and defense evasion." },
  "T1059.003": { name: "Windows Command Shell", tactic: "Execution", description: "Adversaries abuse cmd.exe to execute commands." },
  "T1059.004": { name: "Unix Shell", tactic: "Execution", description: "Adversaries abuse Unix shells (bash, sh, zsh) to execute commands." },
  "T1059.006": { name: "Python", tactic: "Execution", description: "Adversaries abuse Python to execute scripts." },
  "T1059.007": { name: "JavaScript", tactic: "Execution", description: "Adversaries abuse JavaScript for execution." },
  "T1204":     { name: "User Execution", tactic: "Execution", description: "Adversaries rely on user action to execute malicious code." },
  "T1204.001": { name: "Malicious Link", tactic: "Execution", description: "User clicks a malicious link that executes code." },
  "T1204.002": { name: "Malicious File", tactic: "Execution", description: "User opens a malicious file that executes code." },
  "T1569":     { name: "System Services", tactic: "Execution", description: "Adversaries abuse system services to execute commands." },

  // Persistence
  "T1053":     { name: "Scheduled Task/Job", tactic: "Persistence / Execution", description: "Adversaries abuse task scheduling to execute malicious code on a recurring basis." },
  "T1053.005": { name: "Scheduled Task", tactic: "Persistence / Execution", description: "Adversaries create scheduled tasks for persistent execution." },
  "T1547":     { name: "Boot or Logon Autostart Execution", tactic: "Persistence", description: "Adversaries configure malware to run at system boot or logon." },
  "T1547.001": { name: "Registry Run Keys / Startup Folder", tactic: "Persistence", description: "Adversaries use registry run keys or startup folders to persist." },

  // Privilege Escalation
  "T1068":     { name: "Exploitation for Privilege Escalation", tactic: "Privilege Escalation", description: "Adversaries exploit vulnerabilities to elevate privileges." },
  "T1548":     { name: "Abuse Elevation Control Mechanism", tactic: "Privilege Escalation / Defense Evasion", description: "Adversaries bypass UAC or sudo to escalate privileges." },
  "T1548.002": { name: "Bypass User Account Control", tactic: "Privilege Escalation / Defense Evasion", description: "Adversaries bypass Windows UAC to obtain elevated privileges." },

  // Defense Evasion
  "T1027":     { name: "Obfuscated Files or Information", tactic: "Defense Evasion", description: "Adversaries make files or information difficult to analyze." },
  "T1036":     { name: "Masquerading", tactic: "Defense Evasion", description: "Adversaries manipulate features of artifacts to make them appear legitimate." },
  "T1055":     { name: "Process Injection", tactic: "Defense Evasion / Privilege Escalation", description: "Adversaries inject code into running processes to evade detection." },
  "T1070":     { name: "Indicator Removal", tactic: "Defense Evasion", description: "Adversaries delete or modify artifacts to remove evidence of intrusion." },
  "T1070.001": { name: "Clear Windows Event Logs", tactic: "Defense Evasion", description: "Adversaries clear Windows event logs to remove evidence." },
  "T1562":     { name: "Impair Defenses", tactic: "Defense Evasion", description: "Adversaries disable security tools to evade detection." },
  "T1562.001": { name: "Disable or Modify Tools", tactic: "Defense Evasion", description: "Adversaries disable antivirus, EDR, or logging." },

  // Credential Access
  "T1003":     { name: "OS Credential Dumping", tactic: "Credential Access", description: "Adversaries dump credentials from the operating system or software." },
  "T1003.001": { name: "LSASS Memory", tactic: "Credential Access", description: "Adversaries access LSASS process memory to dump credentials." },
  "T1110":     { name: "Brute Force", tactic: "Credential Access", description: "Adversaries use brute force to obtain account credentials." },
  "T1110.001": { name: "Password Guessing", tactic: "Credential Access", description: "Adversaries systematically guess passwords to gain access." },
  "T1110.003": { name: "Password Spraying", tactic: "Credential Access", description: "Adversaries try a single common password across many accounts." },
  "T1555":     { name: "Credentials from Password Stores", tactic: "Credential Access", description: "Adversaries search for credentials in password stores." },
  "T1557":     { name: "Adversary-in-the-Middle", tactic: "Credential Access / Collection", description: "Adversaries intercept network traffic to capture credentials." },
  "T1558":     { name: "Steal or Forge Kerberos Tickets", tactic: "Credential Access", description: "Adversaries steal or forge Kerberos tickets to gain or maintain access using Kerberos authentication." },
  "T1558.001": { name: "Golden Ticket", tactic: "Credential Access", description: "Adversaries forge Kerberos TGTs using the KRBTGT account hash (Golden Ticket attack)." },
  "T1558.002": { name: "Silver Ticket", tactic: "Credential Access", description: "Adversaries forge Kerberos service tickets using a service account hash." },
  "T1558.003": { name: "Kerberoasting", tactic: "Credential Access", description: "Adversaries request Kerberos service tickets and crack them offline to obtain plaintext passwords." },
  "T1558.004": { name: "AS-REP Roasting", tactic: "Credential Access", description: "Adversaries request encrypted TGTs for accounts with pre-authentication disabled and crack them offline." },
  "T1606":     { name: "Forge Web Credentials", tactic: "Credential Access", description: "Adversaries forge credential tokens (cookies, SAML)." },

  // Discovery
  "T1016":     { name: "System Network Configuration Discovery", tactic: "Discovery", description: "Adversaries enumerate network configuration (IP, interfaces, routing)." },
  "T1018":     { name: "Remote System Discovery", tactic: "Discovery", description: "Adversaries enumerate remote hosts on the network." },
  "T1046":     { name: "Network Service Discovery", tactic: "Discovery", description: "Adversaries enumerate services listening on remote hosts." },
  "T1057":     { name: "Process Discovery", tactic: "Discovery", description: "Adversaries enumerate running processes." },
  "T1069":     { name: "Permission Groups Discovery", tactic: "Discovery", description: "Adversaries enumerate local/domain groups and their permissions." },
  "T1069.001": { name: "Local Groups", tactic: "Discovery", description: "Adversaries enumerate local groups." },
  "T1069.002": { name: "Domain Groups", tactic: "Discovery", description: "Adversaries enumerate domain groups (e.g., via net group)." },
  "T1082":     { name: "System Information Discovery", tactic: "Discovery", description: "Adversaries gather system details (OS, architecture, hostname)." },
  "T1083":     { name: "File and Directory Discovery", tactic: "Discovery", description: "Adversaries enumerate files and directories on a system." },
  "T1087":     { name: "Account Discovery", tactic: "Discovery", description: "Adversaries enumerate user accounts." },
  "T1087.001": { name: "Local Account Discovery", tactic: "Discovery", description: "Adversaries enumerate local user accounts." },
  "T1087.002": { name: "Domain Account Discovery", tactic: "Discovery", description: "Adversaries enumerate domain accounts (e.g., via LDAP)." },
  "T1135":     { name: "Network Share Discovery", tactic: "Discovery", description: "Adversaries enumerate accessible network shares." },
  "T1482":     { name: "Domain Trust Discovery", tactic: "Discovery", description: "Adversaries enumerate domain trust relationships." },

  // Lateral Movement
  "T1021":     { name: "Remote Services", tactic: "Lateral Movement", description: "Adversaries use valid accounts to log into remote services." },
  "T1021.001": { name: "Remote Desktop Protocol", tactic: "Lateral Movement", description: "Adversaries use RDP to laterally move to remote systems." },
  "T1021.002": { name: "SMB / Windows Admin Shares", tactic: "Lateral Movement", description: "Adversaries use SMB and Windows admin shares to move laterally." },
  "T1021.003": { name: "Distributed Component Object Model", tactic: "Lateral Movement", description: "Adversaries use DCOM to execute code on remote systems." },
  "T1021.004": { name: "SSH", tactic: "Lateral Movement", description: "Adversaries use SSH to move laterally to remote systems." },
  "T1021.006": { name: "Windows Remote Management", tactic: "Lateral Movement", description: "Adversaries use WinRM (PSRemoting) to execute commands remotely." },
  "T1210":     { name: "Exploitation of Remote Services", tactic: "Lateral Movement", description: "Adversaries exploit vulnerabilities in network services to move laterally." },
  "T1534":     { name: "Internal Spearphishing", tactic: "Lateral Movement", description: "Adversaries use compromised accounts to phish other users internally." },
  "T1550":     { name: "Use Alternate Authentication Material", tactic: "Lateral Movement / Defense Evasion", description: "Adversaries use stolen tokens or hashes to authenticate." },
  "T1550.002": { name: "Pass the Hash", tactic: "Lateral Movement", description: "Adversaries use NTLM hashes to authenticate without knowing the plaintext password." },
  "T1550.003": { name: "Pass the Ticket", tactic: "Lateral Movement", description: "Adversaries use stolen Kerberos tickets to move laterally without needing plaintext credentials." },
  "T1570":     { name: "Lateral Tool Transfer", tactic: "Lateral Movement", description: "Adversaries transfer tools or files between systems in a compromised environment." },

  // Collection
  "T1005":     { name: "Data from Local System", tactic: "Collection", description: "Adversaries collect data stored on the local system." },
  "T1039":     { name: "Data from Network Shared Drive", tactic: "Collection", description: "Adversaries collect data from shared network drives." },
  "T1074":     { name: "Data Staged", tactic: "Collection", description: "Adversaries stage collected data for later exfiltration." },
  "T1114":     { name: "Email Collection", tactic: "Collection", description: "Adversaries collect emails from victims." },
  "T1530":     { name: "Data from Cloud Storage", tactic: "Collection", description: "Adversaries collect data from cloud storage (S3, OneDrive, Google Drive)." },
  "T1560":     { name: "Archive Collected Data", tactic: "Collection", description: "Adversaries compress or encrypt collected data before exfiltration." },

  // Command and Control
  "T1071":     { name: "Application Layer Protocol", tactic: "Command and Control", description: "Adversaries use common application protocols (HTTP, HTTPS, DNS) for C2." },
  "T1071.001": { name: "Web Protocols", tactic: "Command and Control", description: "Adversaries use HTTP/HTTPS for C2 communications." },
  "T1071.004": { name: "DNS", tactic: "Command and Control", description: "Adversaries use DNS for C2 communications." },
  "T1105":     { name: "Ingress Tool Transfer", tactic: "Command and Control", description: "Adversaries transfer tools from an external system into the compromised environment." },
  "T1572":     { name: "Protocol Tunneling", tactic: "Command and Control", description: "Adversaries tunnel C2 traffic inside other protocols to evade detection." },

  // Exfiltration
  "T1041":     { name: "Exfiltration Over C2 Channel", tactic: "Exfiltration", description: "Adversaries exfiltrate data over the existing C2 channel." },
  "T1048":     { name: "Exfiltration Over Alternative Protocol", tactic: "Exfiltration", description: "Adversaries exfiltrate data via protocols other than C2 (FTP, DNS, email)." },
  "T1567":     { name: "Exfiltration Over Web Service", tactic: "Exfiltration", description: "Adversaries exfiltrate data to cloud storage or code repos." },

  // Impact
  "T1486":     { name: "Data Encrypted for Impact", tactic: "Impact", description: "Adversaries encrypt data on target systems to disrupt availability — ransomware." },
  "T1489":     { name: "Service Stop", tactic: "Impact", description: "Adversaries stop or disable services to render them unavailable." },
  "T1490":     { name: "Inhibit System Recovery", tactic: "Impact", description: "Adversaries delete shadow copies and backups to prevent recovery." },
  "T1491":     { name: "Defacement", tactic: "Impact", description: "Adversaries modify visual content to send a message or cause confusion." },
  "T1499":     { name: "Endpoint Denial of Service", tactic: "Impact", description: "Adversaries perform DoS attacks against endpoints." },
  "T1529":     { name: "System Shutdown/Reboot", tactic: "Impact", description: "Adversaries shut down or reboot systems to disrupt operations." },
};

export function getMitreTechnique(id: string): MitreTechnique | undefined {
  return MITRE_TECHNIQUES[id];
}

export function mitreUrl(techniqueId: string): string {
  // T1059.001 → https://attack.mitre.org/techniques/T1059/001/
  return `https://attack.mitre.org/techniques/${techniqueId.replace(".", "/")}/`;
}
