# Active Directory Compromise — Complete Attack Chain Reference

**Audience:** PathDefend engineers, chatbot context, sales engineers, IT directors who want depth.
**Purpose:** Explain exactly how attackers move from an initial foothold to full control of a school district's Active Directory — and why that means every student record, staff credential, and district system is exposed.

---

## Table of Contents

1. [What Active Directory Is and Why It Is the Target](#1-what-active-directory-is-and-why-it-is-the-target)
2. [The K-12 Threat Model](#2-the-k-12-threat-model)
3. [Phase 1 — Initial Access](#3-phase-1--initial-access)
4. [Phase 2 — Establishing a Foothold](#4-phase-2--establishing-a-foothold)
5. [Phase 3 — Internal Reconnaissance](#5-phase-3--internal-reconnaissance)
6. [Phase 4 — Credential Access](#6-phase-4--credential-access)
7. [Phase 5 — Lateral Movement](#7-phase-5--lateral-movement)
8. [Phase 6 — Privilege Escalation to Domain Admin](#8-phase-6--privilege-escalation-to-domain-admin)
9. [Phase 7 — Domain Persistence](#9-phase-7--domain-persistence)
10. [Phase 8 — Impact — Data Theft and Ransomware](#10-phase-8--impact--data-theft-and-ransomware)
11. [Protocol Deep Dives](#11-protocol-deep-dives)
12. [The Complete K-12 Attack Chain](#12-the-complete-k-12-attack-chain)
13. [How PathDefend Detects Each Phase](#13-how-pathdefend-detects-each-phase)

---

## 1. What Active Directory Is and Why It Is the Target

### 1.1 Active Directory as the Identity Backbone

Active Directory (AD) is Microsoft's directory service — a centralized database that answers one fundamental question for every Windows computer on the network: **"Is this user who they say they are, and what are they allowed to do?"**

Every Windows machine in a district is joined to an AD **domain** (e.g., `lusd.local`). The **Domain Controller (DC)** is the server that runs AD. There is typically one primary DC and one or more backup DCs for redundancy.

AD stores:
- Every user account (teachers, staff, IT, administrators)
- Every computer account (workstations, servers, laptops)
- Every security group (e.g., `Domain Admins`, `Staff`, `IT-Department`)
- Group Policies (rules that control what users and computers can do)
- Service accounts (accounts used by applications like email, databases, backup systems)
- Password hashes for every account

### 1.2 Why AD Is Called the "Crown Jewel"

When an attacker controls Active Directory, they control everything that trusts it:

| What AD controls | What that means for an attacker |
|-----------------|-------------------------------|
| All user accounts | Can log in as any person in the district |
| All computer accounts | Can run code on any Windows machine |
| Group Policy | Can push malware to every machine simultaneously |
| Service accounts | Can access the SIS database, email server, file shares |
| Trust relationships | May extend access to cloud services (Azure AD, M365) |
| Password hashes | Can impersonate any account indefinitely without knowing the plaintext password |

**Owning AD = owning the district.** It is not a stepping stone — it is the finish line.

### 1.3 The Domain Controller

The Domain Controller is the most critical server in any Windows environment. It runs:
- **Kerberos Key Distribution Center (KDC)** — issues authentication tickets
- **LDAP server** — answers directory queries
- **DNS server** — resolves hostnames inside the domain
- **Sysvol/NETLOGON shares** — stores Group Policy files, login scripts
- **AD database (NTDS.dit)** — the file containing every password hash in the domain

If an attacker can read `NTDS.dit`, they have every password hash for every account in the district. Game over.

---

## 2. The K-12 Threat Model

### 2.1 Why Schools Are Structurally Vulnerable

School districts share a set of structural properties that make AD compromise faster and easier than in a corporate environment:

**Flat networks.** Most districts run a single VLAN or lightly segmented network. Student Chromebooks, staff laptops, servers, and the SIS database all share the same broadcast domain — or are separated by a firewall rule that says "allow all internal traffic." A student device can reach the domain controller directly.

**Underfunded IT.** The average K-12 district has 1 IT staff member per 500 students. Security-specific staff is nearly nonexistent. Patches are months behind. Password policies are weak. Monitoring is absent.

**Legacy service accounts.** Schools run software that has not been updated in years — student information systems, library software, cafeteria payment systems. These run under service accounts with passwords that have not been rotated in years, often with Domain Admin rights because the vendor required it during installation.

**High device churn.** Thousands of student Chromebooks, staff laptops, and classroom computers. An IT director cannot track whether each device is patched. An unpatched device on the network is an attacker's entry point.

**Trust-based culture.** Schools are designed to be open environments. Staff members share passwords. IT helpdesk resets passwords on a phone call without verifying identity. Phishing success rates in K-12 are significantly higher than in corporate environments.

### 2.2 The Ultimate Target: Student Data and Ransomware

Attackers targeting K-12 districts have two goals:

1. **Ransomware.** Encrypt every server, every file share, every backup. Demand $500K–$2M. Districts pay because they cannot operate without their systems. The 2024 PowerSchool breach exposed 60M+ student records because attackers had persistence in the SIS for months before discovery.

2. **Data exfiltration.** Student PII (name, DOB, address, SSN for free-lunch eligibility, mental health records, disciplinary records) sells for $300–$500 per record on dark web markets — more than adult credit card data, because children's credit is clean and the fraud goes undetected for years.

Both goals require AD compromise. Ransomware needs AD to push encryption payloads via Group Policy to every machine simultaneously. Data exfiltration needs AD credentials to access the SIS database and FERPA-protected records.

---

## 3. Phase 1 — Initial Access

An attacker needs one foothold inside the district network. They have many options.

### 3.1 Phishing — The Most Common Entry Point

**How it works:**

A staff member receives an email that appears to come from a trusted source — the superintendent, a vendor, Microsoft, or a parent. The email contains either:

- A **malicious link** that leads to a credential harvesting page (fake Microsoft login)
- A **malicious attachment** (Word document with macros, PDF with embedded exploit, ISO file)

When the staff member clicks, one of two things happens:

**Credential theft:** The victim types their username and password into the fake login page. The attacker now has valid domain credentials. No malware needed, no detection by antivirus.

**Malware execution:** A payload runs on the victim's machine. This is typically a **loader** or **dropper** — a small program whose only job is to download and execute the real attack tool. Common examples: Cobalt Strike beacon, Metasploit Meterpreter, Sliver, Havoc. The payload establishes a **Command and Control (C2)** channel — an outbound HTTPS connection to the attacker's server that keeps a persistent, interactive shell open on the victim's machine.

**Why phishing works better in K-12:**
- Staff do not receive security awareness training
- IT directors receive hundreds of emails from vendors and parents daily — difficult to distinguish
- The PowerSchool breach started with a credential phishing email to a vendor employee who had access to the SIS

### 3.2 VPN and Remote Access Exploitation

Many districts use VPN for remote work. Common products: Cisco AnyConnect, Fortinet FortiClient, Pulse Secure, SonicWall.

**Credential stuffing.** Attackers take credential lists from previous breaches (available cheaply) and try them against the district's VPN login page. Staff who reuse passwords — common in K-12 — give the attacker direct VPN access and an IP address inside the network.

**VPN appliance vulnerabilities.** VPN appliances running outdated firmware are directly exposed to the internet. High-profile exploits:
- **CVE-2018-13379 (Fortinet FortiOS)** — unauthenticated path traversal exposes VPN session credentials. Used in thousands of attacks against schools. CVSS 9.8.
- **CVE-2019-11510 (Pulse Secure)** — unauthenticated arbitrary file read. Exposed session cookies, allowing direct network access.
- **CVE-2021-20038 (SonicWall SMA)** — stack-based buffer overflow, unauthenticated RCE. CVSS 9.8.

A district running a 3-year-old FortiGate firmware version is broadcasting its vulnerability to every threat intelligence feed.

### 3.3 Exposed RDP (Remote Desktop Protocol)

Some districts expose Windows servers directly to the internet on TCP port 3389 (RDP). This is shockingly common in K-12 because an IT director set it up for remote administration years ago and forgot about it.

**Brute force.** Automated tools try millions of username/password combinations per hour against an open RDP port. A weak password (`Summer2024!`) falls in minutes.

**BlueKeep (CVE-2019-0708).** An unauthenticated, wormable RCE vulnerability in older Windows RDP implementations (Windows 7, Server 2008). A single unpatched server exposed on port 3389 can be compromised without credentials.

**RDP session hijacking.** If an attacker already has code execution on a machine in the same network, they can hijack disconnected RDP sessions of other users — including administrator sessions — without knowing the password.

### 3.4 Student Device Pivot

A student Chromebook is a managed endpoint, but students are creative. An unmanaged personal laptop brought to school, connected to the guest WiFi, or worse — the staff WiFi — is completely outside the district's MDM and patch management.

More directly: **flat networks mean student devices can reach staff network resources.** If the student VLAN has routing access to the staff VLAN (a common misconfiguration), a student running network scanning tools from their laptop can discover domain controllers, file servers, and the SIS server directly.

---

## 4. Phase 2 — Establishing a Foothold

Once inside the network, the attacker's first priority is persistence — the ability to maintain access even if the phished staff member changes their password or the IT director reboots the compromised machine.

### 4.1 Command and Control (C2) Channels

A modern C2 framework (Cobalt Strike, Sliver, Havoc) runs a lightweight agent (called a **beacon** or **implant**) on the compromised machine. The agent:
- Makes outbound HTTPS connections to the attacker's server every N seconds (the **sleep interval**)
- Receives commands and executes them
- Returns output over the same HTTPS channel
- Uses legitimate-looking domains and SSL certificates to blend with normal web traffic

From the network's perspective, this looks identical to a staff member browsing the web. Standard firewall rules that block inbound connections do not stop outbound HTTPS beaconing.

### 4.2 Persistence Mechanisms

The attacker installs persistence so that if the machine reboots, the beacon restarts automatically:

- **Registry Run keys** — `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` — the malware runs at user login
- **Scheduled Tasks** — a task that runs the payload every 5 minutes
- **Windows Services** — the payload is registered as a system service (survives reboots, runs as SYSTEM)
- **WMI Event Subscriptions** — a WMI trigger that executes the payload when a specific event occurs (user login, network connection, time trigger)
- **DLL Hijacking** — replacing a legitimate DLL that a trusted application loads, so the malware runs inside the trusted process

### 4.3 Defense Evasion

Modern attack tools use several techniques to avoid antivirus and EDR detection:
- **Process injection** — injecting malicious code into a legitimate process (svchost.exe, explorer.exe) so the code runs under a trusted process name
- **Living-off-the-land (LOTL)** — using built-in Windows tools (PowerShell, WMI, certutil, mshta) to perform attack steps, avoiding custom malware entirely
- **AMSI bypass** — patching the Anti-Malware Scan Interface in memory so PowerShell scripts are not scanned
- **Reflective DLL injection** — loading malicious DLLs directly into memory without touching disk

---

## 5. Phase 3 — Internal Reconnaissance

With a foothold established, the attacker maps the network from the inside. This phase is entirely passive and generates almost no alerts.

### 5.1 LDAP Enumeration

**Protocol: LDAP (Lightweight Directory Access Protocol)**
**Port:** 389 (cleartext), 636 (LDAPS/TLS)
**Authentication required:** Any valid domain user account (even the lowest-privilege account)

LDAP is the query language for Active Directory. Every domain-joined machine speaks LDAP constantly — it is how Windows resolves group memberships, applies Group Policy, and checks user attributes.

An attacker with any valid domain credential (even a student account) can query LDAP to enumerate:
- Every user account in the domain, including disabled accounts
- Every group and every member of every group
- Which accounts are members of `Domain Admins`, `Enterprise Admins`, `Schema Admins`
- Which accounts have `AdminCount=1` (protected accounts)
- Password policy (minimum length, lockout threshold — tells the attacker how aggressively they can brute-force)
- Trust relationships with other domains
- Service Principal Names (SPNs) — which accounts are tied to services (critical for Kerberoasting, Phase 6)
- Accounts with `DONT_REQUIRE_PREAUTH` flag set (critical for AS-REP Roasting, Phase 6)
- Computer accounts — every Windows machine in the domain, including servers
- Organizational Unit (OU) structure — reveals the network's logical layout

**The tool:** BloodHound + SharpHound. SharpHound is a C# binary that runs on the compromised machine and makes LDAP queries to enumerate the entire AD structure. BloodHound is a graph visualization tool that ingests the data and computes attack paths — shortest paths to Domain Admin from any starting account. This is the same graph computation PathDefend does, but from the attacker's perspective.

A single SharpHound collection against a 2,000-user district takes 3–5 minutes and generates almost no logs (LDAP queries are normal traffic).

### 5.2 DNS Enumeration

**Protocol: DNS (Domain Name System)**
**Port:** 53 (UDP and TCP)

The district's DNS server (usually the Domain Controller) knows every hostname in the domain. An attacker can enumerate:
- All A records (hostname → IP mappings) — reveals every server
- All SRV records — reveals the location of domain controllers, LDAP servers, Kerberos KDCs, SIP servers
- Zone transfer (if misconfigured) — dumps the entire DNS database in one request

From DNS alone, an attacker can identify the domain controller (`_ldap._tcp.dc._msdcs.lusd.local`), all servers, and typically infer purpose from naming conventions (`sis-server`, `dc01`, `fileserver01`, `backup01`).

### 5.3 Network Scanning

**Protocol: ICMP, TCP SYN scan**

A compromised machine on a flat network can scan the entire subnet. `nmap` or a custom scanner identifies:
- Which IP addresses are alive (ICMP ping, or TCP connection to port 80/443)
- Which ports are open on each host
- Service fingerprinting — what software is running on each port, and what version

From this, the attacker builds a map:
```
10.0.0.1   — Domain Controller (ports 88, 135, 389, 445, 464, 636, 3268, 3269)
10.0.0.5   — File server (port 445)
10.0.0.10  — SIS database server (port 1433 — SQL Server)
10.0.0.15  — Email server (ports 25, 443)
10.0.1.0/24 — Staff laptops
10.1.0.0/24 — Student devices
```

### 5.4 SMB Enumeration

**Protocol: SMB (Server Message Block)**
**Port:** 445 (modern), 139 (legacy NetBIOS over TCP)

SMB is the Windows file sharing protocol. An attacker with any domain credential can:
- List all shares on any server (`\\fileserver01\` → `Finance$`, `HR$`, `Student Records$`)
- Check ACLs — which shares they can read without elevated privileges
- Discover interesting files (password spreadsheets, configuration files with embedded credentials, backup files)
- Identify servers running outdated SMB versions (SMBv1 — vulnerable to EternalBlue/MS17-010)

---

## 6. Phase 4 — Credential Access

This is the most technically complex phase. The attacker needs to escalate from a low-privilege foothold (one compromised staff account) to credentials that allow access to domain controllers and high-value servers. There are many techniques, each exploiting a different protocol or Windows authentication mechanism.

### 6.1 NTLM Authentication — The Foundation

**How NTLM works:**

Windows stores passwords as **NTLM hashes** (specifically, MD4 hashes of the UTF-16 little-endian encoded password). The actual plaintext password is never stored — only the hash.

When a user authenticates to a network resource using NTLM:
1. Client sends a `NEGOTIATE` message to the server
2. Server sends a `CHALLENGE` message containing a random 8-byte nonce (the **challenge**)
3. Client takes the NTLM hash of the user's password, uses it to encrypt the challenge, and sends back a `AUTHENTICATE` message containing the **Net-NTLM response**
4. Server sends the challenge + response to the Domain Controller for verification
5. DC looks up the user's NTLM hash, encrypts the same challenge with it, and compares — if they match, authentication succeeds

**Critical property:** The NTLM hash itself can be used to authenticate — you do not need the plaintext password. This is the foundation of Pass-the-Hash.

**Net-NTLMv2 hashes** (the challenge + response captured on the wire) are different from NTLM hashes — they cannot be directly used for Pass-the-Hash, but they can be cracked offline.

### 6.2 LLMNR / NBT-NS Poisoning

**Protocols:** LLMNR (Link-Local Multicast Name Resolution, UDP 5355), NBT-NS (NetBIOS Name Service, UDP 137)

These are Windows fallback name resolution protocols. When DNS fails to resolve a hostname, Windows broadcasts an LLMNR/NBT-NS query to the entire local subnet: *"Does anyone know where `FILESERV` is?"*

**The attack:**

The attacker runs **Responder** (a tool) on their compromised machine. Responder listens for LLMNR/NBT-NS broadcasts and answers every one: *"Yes, I know where that is — it's at my IP address."*

The victim's machine, believing it found the requested host, attempts to authenticate to the attacker's fake server. It sends a Net-NTLMv2 challenge/response.

Responder captures the Net-NTLMv2 hash — the username and the hash of the password combined with a challenge. This hash can be:
1. **Cracked offline** using hashcat/John the Ripper against a wordlist. A weak password (`Welcome1!`, `Lakewood2024`) cracks in seconds on modern GPU hardware.
2. **Relayed** to another server in a relay attack (see 6.3 below)

**Why this works in K-12:** Staff mistype server names constantly. A teacher trying to access `\\FILESERVER\` who accidentally types `\\FILESERV\` triggers an LLMNR broadcast. On a flat network, the attacker's machine receives it. Responder runs silently in the background, collecting hashes all day.

**Detection:** Unusual LLMNR traffic, multiple authentication attempts to an unknown IP.

### 6.3 NTLM Relay Attacks

**Tool:** ntlmrelayx (part of Impacket)

Instead of capturing and cracking the Net-NTLMv2 hash, the attacker relays it in real time to a different server that trusts NTLM authentication.

**The chain:**
1. Victim machine attempts to authenticate to attacker's fake server (via LLMNR poisoning or other means)
2. Attacker relays the authentication to a real target server (e.g., the file server, another workstation) before it expires
3. The target server sees a valid NTLM authentication from the victim's account
4. The attacker now has an authenticated session on the target server, operating as the victim user

**SMB Signing bypass:** SMB signing is a security feature that prevents relay attacks by cryptographically signing SMB packets. However, many Windows workstations have SMB signing disabled by default (only Domain Controllers require it). The attacker targets machines without SMB signing.

**Critical impact:** If the attacker relays credentials of an account that has local admin rights on the target machine (common for IT staff accounts, service accounts), they immediately get administrative access on that machine — allowing them to dump credentials from memory.

### 6.4 LSASS Memory Dumping

**Tool:** Mimikatz, ProcDump, comsvcs.dll

**What LSASS is:** The Local Security Authority Subsystem Service (`lsass.exe`) is the Windows process responsible for authentication. It caches credentials in memory so that users do not need to re-authenticate for every resource access.

LSASS memory contains:
- **NTLM hashes** of recently logged-in users
- **Kerberos tickets** (TGTs and service tickets)
- **Plaintext passwords** in some configurations (WDigest authentication, enabled by default on Windows 7/Server 2008 and older, and sometimes re-enabled by legacy software)
- **Cached domain credentials** (stored encrypted on disk for offline login)

**The attack:**

With local admin rights on a machine, the attacker dumps the LSASS process memory:

```
# Using Mimikatz
privilege::debug
sekurlsa::logonpasswords

# Using built-in tools (LOTL — no custom malware needed)
# Create a minidump of lsass using comsvcs.dll:
rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump 624 lsass.dmp full
```

The dump contains the credentials of every user currently or recently logged into that machine. In a school, a domain admin's credentials are likely in the LSASS of every machine they've ever logged into — including teacher workstations and helpdesk machines.

**Why K-12 is vulnerable:** IT directors log into student machines to fix problems. Their Domain Admin credentials are now cached in LSASS on every machine they've touched. A compromise of any one of those machines yields Domain Admin credentials.

### 6.5 Pass-the-Hash (PtH)

Once the attacker has an NTLM hash (from Responder, LSASS dump, or NTDS.dit), they can authenticate as that user to any service that accepts NTLM authentication — **without ever knowing the plaintext password**.

**How it works:**

In the NTLM authentication handshake, the client uses the NTLM hash to encrypt the challenge. The attacker already has the hash. They substitute their hash into the authentication process.

```
# Mimikatz
sekurlsa::pth /user:it.director /domain:lusd.local /ntlm:32ED87BDB5FDC5E9CBA88547376818D4 /run:cmd.exe
```

This opens a command prompt running as `it.director`, authenticated via the hash. The attacker can now:
- Access file shares: `net use \\dc01\sysvol`
- Execute commands remotely via WMI, PSExec, WinRM
- Dump credentials from more machines

**The amplification effect:** One hash compromises every machine that account can access. An IT director's hash compromises every machine in the district.

### 6.6 Kerberos Authentication — The Foundation

**Protocol: Kerberos**
**Port:** 88 (TCP and UDP)

Kerberos is the primary authentication protocol in modern Windows domains. It is more secure than NTLM but introduces its own attack surface.

**How Kerberos works (simplified):**

```
Step 1 — AS-REQ (Authentication Service Request)
  Client → KDC: "I am user jsmith. Please give me a TGT."
  Client encrypts a timestamp with jsmith's NTLM hash as proof of identity.

Step 2 — AS-REP (Authentication Service Reply)
  KDC → Client: Here is your TGT (Ticket Granting Ticket).
  TGT is encrypted with the KDC's secret key (krbtgt account hash).
  Client cannot read the TGT, but presents it to request service tickets.

Step 3 — TGS-REQ (Ticket Granting Service Request)
  Client → KDC: "I have a TGT. Please give me a service ticket for \\fileserver\share."
  Client presents the TGT.

Step 4 — TGS-REP (Ticket Granting Service Reply)
  KDC → Client: Here is a service ticket for fileserver.
  Service ticket is encrypted with the service account's NTLM hash.
  Client cannot read it, but presents it to the service.

Step 5 — AP-REQ (Application Request)
  Client → Service: "Here is my service ticket."
  Service decrypts it with its own hash, verifies the contents, grants access.
```

**Key insight:** The KDC issues service tickets encrypted with the **service account's hash**. Anyone who captures a service ticket and knows the service account's hash can decrypt it. This is the basis of Kerberoasting.

### 6.7 Kerberoasting

**What it targets:** Service accounts with Service Principal Names (SPNs) registered in AD.

**SPNs explained:** Any service (SQL Server, IIS, Exchange, a custom application) that needs Kerberos authentication registers an SPN in AD. The SPN links the service to the AD account running it. Example:
```
MSSQLSvc/sis-server.lusd.local:1433    → service account: svc_sis_db
HTTP/webmail.lusd.local                 → service account: svc_exchange
```

**The attack:**
1. Attacker queries LDAP for all accounts with SPNs registered (any domain user can do this)
2. Attacker requests a service ticket (TGS) for each SPN from the KDC — this is a completely normal Kerberos operation, generates no alert
3. The KDC returns service tickets encrypted with the service account's NTLM hash
4. Attacker captures these tickets and attempts offline password cracking

```python
# Using Impacket's GetUserSPNs.py
python3 GetUserSPNs.py lusd.local/jsmith:Password123 -dc-ip 10.0.0.1 -request
```

**Why this is devastating in K-12:**
- Service accounts are often ancient — created when a vendor installed the SIS 8 years ago
- They frequently have never-expiring passwords and names like `svc_powerschool` or `sqlservice`
- Their passwords are often vendor-default or set by the installer (`Service!2016`)
- They are often members of `Domain Admins` because the vendor required it
- Cracking a service account password = Domain Admin

**Detection:** Unusual TGS requests for service accounts at odd hours, bulk SPN enumeration via LDAP.

### 6.8 AS-REP Roasting

**What it targets:** User accounts with `DONT_REQUIRE_PREAUTH` flag set in AD.

**Kerberos Pre-Authentication explained:** By default, when a client sends an AS-REQ (step 1 of Kerberos), it includes a timestamp encrypted with the user's hash. The KDC verifies this timestamp to confirm the client actually knows the user's password. This is **pre-authentication** — it prevents an attacker from requesting a TGT for any account and receiving encrypted data to crack.

Some accounts have pre-authentication **disabled** — the KDC will return a TGT to anyone who asks for it, without verifying they know the password. This is sometimes set by legacy software or misconfiguration.

**The attack:**
1. Attacker queries LDAP for accounts with `DONT_REQUIRE_PREAUTH` set (any domain user can do this)
2. Attacker sends AS-REQ for each such account — no credentials needed for this step
3. KDC returns an AS-REP encrypted with the account's NTLM hash
4. Attacker cracks the AS-REP offline

```python
# Using Impacket's GetNPUsers.py
python3 GetNPUsers.py lusd.local/ -no-pass -usersfile users.txt -dc-ip 10.0.0.1
```

**No credentials required.** AS-REP Roasting can be performed from outside the network (if the KDC port 88 is exposed) with nothing but a username list.

### 6.9 DCSync

**What it does:** Extracts every password hash from Active Directory, including the `krbtgt` account, without logging into the Domain Controller or touching `NTDS.dit`.

**How it works:**

Domain Controllers replicate AD data between each other using the **MS-DRSR (Directory Replication Service Remote Protocol)**. When a secondary DC needs to sync, it sends a `DRSGetNCChanges` request to the primary DC, which responds with all changed AD objects including password hashes.

Mimikatz implements the same protocol. With the right privileges, an attacker's machine (not a DC) can send `DRSGetNCChanges` to the DC and receive every user's NTLM hash.

**Required privilege:** `Replicating Directory Changes All` — normally only Domain Admins and DC computer accounts have this. However, this permission can be granted to any account via ACL abuse.

```
# Mimikatz
lsadump::dcsync /domain:lusd.local /all /csv
```

Output: Every account in the domain, every NTLM hash, every Kerberos key.

**The krbtgt hash:** The `krbtgt` account hash is used to encrypt all Kerberos Ticket Granting Tickets. Whoever has this hash can create **Golden Tickets** — forged TGTs for any account (see Phase 7).

---

## 7. Phase 5 — Lateral Movement

With credentials obtained, the attacker moves from machine to machine until reaching the Domain Controller or a high-value server.

### 7.1 SMB / PsExec

**Protocol: SMB (Server Message Block)**
**Port:** 445

SMB is used for file sharing, printer sharing, and remote administration. With admin credentials (hash or plaintext), an attacker can execute commands on any remote Windows machine using PsExec-style techniques:

1. Connect to the `ADMIN$` or `IPC$` share on the target (authenticates via NTLM or Kerberos)
2. Upload a service binary to `C:\Windows\`
3. Create and start a Windows service that runs the binary
4. Receive a shell or execute the desired command
5. Delete the binary and stop the service

This is exactly how legitimate tools like `PSExec.exe` work — attackers use the same mechanism.

**SMBv1 and EternalBlue (MS17-010):** SMBv1 is an ancient version of the protocol with a critical vulnerability (patched in 2017) that allows unauthenticated, wormable remote code execution. Many older Windows machines in school districts still have SMBv1 enabled. WannaCry and NotPetya spread via EternalBlue — these ransomware families hit multiple school districts.

**Detection:** Unusual admin share access, service creation events, connections to `ADMIN$` from non-IT machines.

### 7.2 WMI (Windows Management Instrumentation)

**Protocol: DCOM/RPC**
**Port:** 135 (endpoint mapper), then dynamic high ports (49152+)

WMI is a Windows management framework that allows querying system information and executing commands on local and remote systems. With admin credentials:

```powershell
# Remote command execution via WMI (no files written to disk)
$cred = New-Object System.Management.Automation.PSCredential("lusd\it.director", $secpasswd)
Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList "cmd.exe /c whoami > C:\result.txt" -ComputerName dc01 -Credential $cred
```

WMI is built into Windows, generates minimal logs, and is frequently used by legitimate management tools — making malicious WMI use hard to distinguish.

**WMI Event Subscriptions for persistence:**
```
# Create a WMI event subscription that executes payload every time any user logs in
New-WMIEvent -Filter ... -Consumer ... # attacker's reverse shell command
```

This persistence mechanism is extremely difficult to detect and survives reboots.

### 7.3 WinRM / PowerShell Remoting

**Protocol: WS-Management (HTTP/HTTPS)**
**Ports:** 5985 (HTTP), 5986 (HTTPS)

WinRM is the Windows implementation of the WS-Management protocol. PowerShell Remoting uses WinRM.

With admin credentials:
```powershell
Enter-PSSession -ComputerName dc01 -Credential lusd\it.director
# Now running an interactive PowerShell session on the domain controller
```

PowerShell Remoting is enabled by default on Windows Server 2012+ and is heavily used by IT teams for legitimate administration — difficult to distinguish malicious from legitimate use.

### 7.4 RDP (Remote Desktop Protocol)

**Port:** 3389 (TCP)

RDP provides full graphical desktop access to a remote machine. With credentials:
```
mstsc /v:dc01.lusd.local
```

**Pass-the-Hash with RDP (Restricted Admin mode):** On systems with Restricted Admin mode enabled, it is possible to authenticate via RDP using only an NTLM hash (no plaintext password needed).

**RDP session hijacking:** Windows maintains disconnected RDP sessions in memory. With SYSTEM-level access, an attacker can hijack a disconnected session of another user — including a Domain Admin who walked away from their computer — without knowing the password:
```
tscon [session_id] /dest:console
```

### 7.5 DCOM (Distributed Component Object Model)

**Port:** 135 (RPC endpoint mapper)

DCOM allows execution of COM objects on remote machines. Several COM objects can be used for remote code execution — legitimate Windows functionality repurposed for lateral movement:

```powershell
$com = [Activator]::CreateInstance([Type]::GetTypeFromProgID("MMC20.Application", "dc01"))
$com.Document.ActiveView.ExecuteShellCommand("cmd.exe", $null, "/c whoami > C:\out.txt", "7")
```

DCOM-based lateral movement generates no SMB traffic and bypasses many detection rules tuned for PsExec patterns.

### 7.6 Pass-the-Ticket (PtT)

**Protocol: Kerberos**

Kerberos tickets (TGTs and service tickets) are stored in memory on Windows machines. With admin access to a machine, an attacker can extract tickets using Mimikatz:

```
sekurlsa::tickets /export
```

This exports `.kirbi` files — the actual Kerberos tickets. These can be imported into another session:

```
kerberos::ptt it.director.kirbi
```

The attacker is now authenticated as `it.director` using a real, valid Kerberos ticket — no hash needed. The ticket lasts until its expiry (default 10 hours for TGTs, typically shorter for service tickets).

**Overpass-the-Hash (Pass-the-Key):** Converting an NTLM hash to a Kerberos TGT. Useful when NTLM is blocked:
```
sekurlsa::pth /user:it.director /domain:lusd.local /ntlm:HASH /run:"klist"
```

---

## 8. Phase 6 — Privilege Escalation to Domain Admin

The attacker has credentials for one or more domain accounts, but not necessarily Domain Admin. This phase escalates to full domain control.

### 8.1 ACL Abuse

Active Directory uses Access Control Lists (ACLs) to define what actions accounts can perform on AD objects. Misconfigurations in ACLs are extremely common and create escalation paths invisible to most security tools.

**Common exploitable ACL rights:**

| ACL Right | What an attacker can do |
|-----------|------------------------|
| `GenericAll` | Full control — reset password, add to groups, modify any attribute |
| `GenericWrite` | Write any attribute — can set SPN to enable Kerberoasting, write `msDS-KeyCredentialLink` for shadow credentials |
| `WriteOwner` | Change the object's owner — then grant yourself `GenericAll` |
| `WriteDACL` | Modify the object's ACL — grant yourself any right |
| `ForceChangePassword` | Reset any user's password without knowing the current password |
| `AddMember` | Add any user to a group — add yourself to `Domain Admins` |
| `AllExtendedRights` | Perform all extended operations — includes `Reset Password`, `Replicating Directory Changes All` |

**Example escalation chain:**
```
Compromised account: jsmith (regular teacher)
jsmith has GenericWrite on svc_backup
svc_backup has GenericAll on Domain Admins group

Attack:
1. Set an SPN on svc_backup → Kerberoast it → crack the password
2. Use svc_backup's password to add jsmith to Domain Admins
3. jsmith is now Domain Admin
```

BloodHound visualizes these ACL chains automatically. In a typical K-12 AD, there are multiple paths from any domain user to Domain Admin.

### 8.2 AdminSDHolder Abuse

**What AdminSDHolder is:** A special AD object that defines the security descriptor (ACL) for all privileged accounts and groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, etc.). The `SDPropagator` process runs every 60 minutes and resets the ACLs of all protected accounts to match AdminSDHolder.

**The attack:**
1. With Domain Admin rights (or `WriteDACL` on AdminSDHolder), modify AdminSDHolder's ACL to grant a low-privilege account `GenericAll`
2. Wait up to 60 minutes for SDPropagator to run
3. The low-privilege account now has `GenericAll` over every Domain Admin — including newly created ones
4. Remove your Domain Admin account — but maintain persistent access through the AdminSDHolder ACL

This persistence mechanism survives Domain Admin password resets and account deletions.

### 8.3 Group Policy Object (GPO) Abuse

**What GPOs are:** Group Policy Objects are configuration packages applied to OUs (Organizational Units), users, and computers. GPOs control everything: password policies, software installation, startup scripts, firewall rules, mapped drives.

**With `WriteDACL` or `GenericWrite` on a GPO:**
1. Modify the GPO to add a startup script or scheduled task that runs a malicious payload
2. Every machine in the OU linked to the GPO executes the payload on next startup or Group Policy refresh (every 90 minutes by default)

**With `CreateChild` on an OU:**
1. Create a new GPO and link it to the OU
2. Same effect — code execution on every machine in the OU

**Impact in K-12:** A GPO linked to the root domain applies to every machine in the district. A GPO that installs ransomware can encrypt every Windows machine simultaneously.

### 8.4 Credential Delegation Attacks (Unconstrained Delegation)

**What Kerberos Delegation is:** Some services need to authenticate to other services on behalf of a user. Example: a web application that needs to query the SQL Server using the visiting user's credentials. Kerberos delegation allows this.

**Unconstrained Delegation:** A server configured with unconstrained delegation receives users' TGTs when they authenticate to it. The server stores these TGTs and can use them to impersonate the user to any service in the domain.

**The attack:**
1. Find servers with unconstrained delegation enabled (query LDAP for `TRUSTED_FOR_DELEGATION` flag) — file servers, web servers, and print servers in K-12 often have this set by default
2. Compromise one of these servers (any method)
3. Wait for a privileged user to authenticate to the server (e.g., a Domain Admin prints a document)
4. Extract the Domain Admin's TGT from the server's memory using Mimikatz `sekurlsa::tickets`
5. Use the TGT to impersonate the Domain Admin to the Domain Controller

**PrinterBug / SpoolSample:** An attacker can actively force a Domain Controller to authenticate to a server with unconstrained delegation using the MS-RPRN (Print Spooler) protocol — a feature of Windows Print Spooler that has existed since Windows 2000:

```python
# Force DC01 to authenticate to the attacker-controlled server with unconstrained delegation
python3 SpoolSample.py dc01.lusd.local compelled-server.lusd.local
```

The DC authenticates, its TGT is captured, instant Domain Admin.

### 8.5 Constrained Delegation Abuse

**Constrained Delegation:** A more restricted version — the server can impersonate users, but only to specific target services. Configured via the `msDS-AllowedToDelegateTo` attribute.

**S4U2Self / S4U2Proxy attacks:** Even with constrained delegation, an attacker can:
1. Obtain a service ticket for themselves (S4U2Self — no user involvement needed)
2. Present it as if it were from any user, including a Domain Admin
3. Use S4U2Proxy to extend delegation to the target service

This allows impersonating any user (including Domain Admin) to the configured target service, without that user ever authenticating.

### 8.6 Resource-Based Constrained Delegation (RBCD) Abuse

With `GenericWrite` on a computer account, an attacker can configure RBCD to allow their controlled machine to impersonate any user to the target computer — effectively gaining admin access to any machine they have `GenericWrite` on.

Combined with the ability to create new machine accounts (any domain user can create up to 10 machine accounts by default via the `MachineAccountQuota` attribute), this creates an escalation path from any domain user to admin on arbitrary machines.

---

## 9. Phase 7 — Domain Persistence

Once the attacker has Domain Admin, they establish persistence that survives password resets, account lockouts, and even reboots of the Domain Controller.

### 9.1 Golden Ticket

**What the krbtgt account is:** Every Kerberos TGT is encrypted and signed with the NTLM hash of the `krbtgt` account — a special account whose only purpose is Kerberos ticket encryption. Every Domain Controller shares the same `krbtgt` hash.

**The attack:**
1. Extract the `krbtgt` NTLM hash via DCSync:
   ```
   lsadump::dcsync /user:krbtgt
   ```
2. Forge a TGT for any account with any group memberships, any expiry time, for any domain:
   ```
   kerberos::golden /user:Administrator /domain:lusd.local /sid:S-1-5-21-... /krbtgt:HASH /groups:512 /ticket:golden.kirbi
   ```
3. Use the Golden Ticket to authenticate as Domain Admin forever

**Duration:** A Golden Ticket forged with the `krbtgt` hash is valid for up to 10 years. The only way to invalidate it is to **rotate the `krbtgt` password twice** (because the previous hash is also cached). Most organizations never do this.

**What it means:** Even if the district discovers the breach, resets every user password, and deploys new machines — if they don't rotate `krbtgt` twice, the attacker retains full domain access through their Golden Ticket.

### 9.2 Silver Ticket

Similar to a Golden Ticket, but forges a **service ticket** rather than a TGT. A service ticket is encrypted with the service account's hash, not `krbtgt`.

**Advantage:** Silver Tickets do not contact the KDC — they are presented directly to the target service. This means KDC logging (which might detect Golden Ticket use) does not apply.

A Silver Ticket for the SQL Server service account gives persistent access to the SIS database, silently, without touching the Domain Controller.

### 9.3 Skeleton Key

**Tool:** Mimikatz `misc::skeleton`

Patches the Domain Controller's LSASS in memory to accept a single master password (`mimikatz` by default) for every account in the domain, while the real passwords continue to work.

```
# On a compromised DC:
privilege::debug
misc::skeleton
```

After this, any account can be logged into with either its real password OR the skeleton key. This patch does not survive a DC reboot, but it can be re-applied via persistence mechanisms.

### 9.4 DSRM Account Abuse

Every Domain Controller has a **Directory Services Restore Mode (DSRM)** account — a local administrator account used for AD recovery. Its password is typically set once during DC promotion and never changed.

With Domain Admin, set the DSRM account password and configure the DC to allow network DSRM authentication:
```
# Set DSRM password
ntdsutil "set dsrm password" "reset password on server dc01" NULL new-password quit quit

# Allow DSRM network logon (requires registry change on DC)
reg add HKLM\System\CurrentControlSet\Control\Lsa /v DsrmAdminLogonBehavior /t REG_DWORD /d 2
```

Now the DSRM account (local to the DC, not a domain account) can be used for network authentication. It is invisible to domain-level monitoring and unaffected by domain password resets.

### 9.5 AD Object Backdoors

Add a low-privilege account to the `Domain Admins` group — this is obvious. Instead, sophisticated attackers create invisible backdoors:

- **ACL backdoor:** Grant an inconspicuous account `WriteDACL` on the domain root. At any time, that account can grant itself Domain Admin rights in seconds.
- **AdminSDHolder backdoor:** (described above)
- **SID History injection:** Add the Domain Admin SID to a low-privilege user's `sIDHistory` attribute. Windows honors SID History for access control — the user has Domain Admin rights but doesn't appear in the `Domain Admins` group.

---

## 10. Phase 8 — Impact — Data Theft and Ransomware

### 10.1 Student Data Exfiltration

With Domain Admin and service account credentials, the attacker accesses the SIS (Student Information System):

- **PowerSchool:** SQL Server backend, typically `sis-server.lusd.local:1433`. With the SQL service account credentials (obtained via Kerberoasting or LSASS dump), the attacker connects directly: every student's name, date of birth, address, free-lunch eligibility, disciplinary records, IEP and 504 plan data, emergency contacts.

- **File shares:** `\\fileserver\StudentRecords\` — typically open to all staff. Years of report cards, test scores, FERPA-protected documents.

- **Email:** Staff email contains years of parent communications, HR records, legal correspondence. With M365 credentials (or an on-premise Exchange server), a full mailbox export takes minutes.

Data is exfiltrated slowly over weeks before the ransom demand, using encrypted HTTPS connections to attacker-controlled servers (blends with normal web traffic).

### 10.2 Ransomware Deployment

**Domain-wide encryption via Group Policy:**

1. Create a new GPO linked to the domain root
2. Add a startup script that downloads and executes the ransomware binary
3. Force a Group Policy update: `Invoke-GPUpdate -Computer * -Force` (runs as Domain Admin)
4. Every Windows machine in the district executes the ransomware on next startup

**Shadow copy deletion:**
```
vssadmin delete shadows /all /quiet
wmic shadowcopy delete
bcdedit /set {default} bootstatuspolicy ignoreallfailures
bcdedit /set {default} recoveryenabled no
```

This deletes all Volume Shadow Copies (Windows's built-in backup mechanism) before encryption begins, eliminating the most common recovery path.

**Backup targeting:** The attacker specifically targets and encrypts backup servers and NAS devices before encrypting workstations, ensuring no clean restore point exists.

**Timeline:** A well-prepared ransomware deployment can encrypt every machine in a district in under 45 minutes. By the time IT arrives in the morning, the attack is complete.

---

## 11. Protocol Deep Dives

### 11.1 SMB (Server Message Block)

**Purpose:** File sharing, printer sharing, named pipes (IPC), remote administration
**Ports:** 445 (direct), 139 (NetBIOS over TCP/IP)
**Versions:** SMBv1 (1992, deprecated, dangerous), SMBv2 (2006, Windows Vista+), SMBv3 (2012, Windows 8/Server 2012+)

**How SMB works:**
1. TCP connection established on port 445
2. SMB Negotiate: client and server agree on protocol version and security mode
3. SMB Session Setup: authentication (NTLM or Kerberos)
4. Tree Connect: client connects to a specific share (`\\server\sharename`)
5. File operations: create, read, write, delete, query information

**Security features:**
- **SMB Signing:** Cryptographic signing of all SMB packets prevents relay attacks and man-in-the-middle modification. Required on Domain Controllers, optional elsewhere. When disabled, relay attacks work.
- **SMB Encryption:** Available in SMBv3, encrypts the entire SMB session. Not enabled by default.
- **SMBv1 removal:** SMBv1 has no security features and contains EternalBlue (MS17-010) and other critical vulnerabilities. Should be disabled everywhere.

**Why SMB matters for attack paths:** SMB is the primary lateral movement protocol. Nearly every Windows lateral movement technique (PsExec, WMI, service creation, named pipe impersonation) uses SMB for transport. PathDefend maps SMB connections from Meraki/FortiGate logs as `CAN_REACH` edges in the attack graph.

### 11.2 Kerberos

**Purpose:** Authentication in Windows domains
**Port:** 88 (TCP and UDP)
**Components:** KDC (Key Distribution Center, runs on every DC), AS (Authentication Service), TGS (Ticket Granting Service)

**Ticket types:**
- **TGT (Ticket Granting Ticket):** Proves identity to the KDC. Obtained at login. Encrypted with `krbtgt` hash. Lasts 10 hours by default. Presented to KDC when requesting service tickets.
- **Service Ticket (ST/TGS):** Proves identity to a specific service. Encrypted with the service account's hash. Presented directly to the target service. Lasts 10 hours by default.

**Why Kerberos matters for attack paths:** Kerberoasting (offline cracking of service account passwords) and Pass-the-Ticket attacks target the Kerberos protocol. Golden/Silver tickets forge Kerberos authentication entirely. The KDC running on the Domain Controller is the highest-value target in the network.

### 11.3 LDAP (Lightweight Directory Access Protocol)

**Purpose:** Query and modify the Active Directory database
**Ports:** 389 (LDAP, cleartext or with STARTTLS), 636 (LDAPS, TLS from the start), 3268 (Global Catalog LDAP), 3269 (Global Catalog LDAPS)
**Authentication:** NTLM or Kerberos (SASL), or simple bind (username/password — dangerous)

**LDAP operations:**
- `bind` — authenticate
- `search` — query the directory
- `modify` — change attributes
- `add` — create objects
- `delete` — remove objects
- `compare` — test attribute values

**AD-specific LDAP filters used by attackers:**
```
# Find all Domain Admins
(memberOf=CN=Domain Admins,CN=Users,DC=lusd,DC=local)

# Find all accounts with SPNs (Kerberoasting targets)
(&(servicePrincipalName=*)(sAMAccountType=805306368)(!(sAMAccountName=krbtgt)))

# Find accounts without pre-auth required (AS-REP Roasting targets)
(&(userAccountControl:1.2.840.113556.1.4.803:=4194304)(sAMAccountType=805306368))

# Find computers with Unconstrained Delegation
(userAccountControl:1.2.840.113556.1.4.803:=524288)
```

**Why LDAP matters:** LDAP enumeration is the reconnaissance layer. Everything the attacker learns about the domain comes from LDAP. It is also the write interface — ACL abuse, group membership changes, SPN manipulation all happen via LDAP `modify` operations.

### 11.4 NTLM (NT LAN Manager)

**Purpose:** Challenge-response authentication for Windows resources
**Used in:** SMB, HTTP (NTLM over HTTP), LDAP simple bind, RDP (NLA)

**Hash types:**
- **LM hash:** Ancient, deprecated, trivially crackable. Split password into two 7-character chunks, compute DES. Disabled on modern Windows but still stored for compatibility in some configurations.
- **NT hash (NTLM hash):** MD4 hash of the UTF-16LE encoded password. Not salted — same password always produces the same hash across all domains. Stored in SAM database (local), NTDS.dit (domain), LSASS memory.
- **Net-NTLMv1:** Challenge-response using the NT hash. Weak — can be cracked or relayed.
- **Net-NTLMv2:** Challenge-response with client challenge added. Stronger but still crackable with weak passwords.

**Why NTLM matters:** NTLM hashes are the currency of lateral movement. Pass-the-Hash requires NTLM hashes. NTLM relay attacks capture and replay NTLM authentication. Even when Kerberos is the primary protocol, NTLM falls back whenever the target is specified by IP address rather than hostname — and attackers exploit this fallback.

### 11.5 MS-DRSR (Directory Replication Service Remote Protocol)

**Purpose:** Replication of AD data between Domain Controllers
**Transport:** RPC over TCP (port 135 + dynamic)
**Key RPC call:** `DRSGetNCChanges`

This is the protocol DCSync abuses. Legitimate use: DC-to-DC replication of password changes, object modifications, new accounts. Malicious use: any machine with `Replicating Directory Changes All` permission can call `DRSGetNCChanges` and receive password hashes for every account.

**Detection:** `DRSGetNCChanges` calls from non-DC machines — a DC's computer account calling another DC is normal; a workstation or member server doing so is suspicious.

### 11.6 RPC (Remote Procedure Call) / DCOM

**Purpose:** Remote execution of Windows API calls and COM objects
**Ports:** 135 (endpoint mapper), 49152-65535 (dynamic RPC ports)

The endpoint mapper (port 135) is the directory service for RPC. A client connects to port 135 to discover which dynamic port a specific RPC service is listening on, then connects to that port.

RPC is the underlying transport for many Windows protocols: WMI (DCOM), MS-DRSR, MS-RPRN (Print Spooler), MS-EFSR (Encrypting File System Remote Protocol — used in PetitPotam), SAMR (Security Account Manager Remote Protocol — used for password changes).

**PetitPotam (MS-EFSR, CVE-2021-36942):** Forces a DC to authenticate to an attacker-controlled server using NTLM, enabling relay attacks against AD Certificate Services to obtain a Domain Admin certificate. Patches exist but many districts haven't applied them.

### 11.7 DNS (Domain Name System)

**Purpose:** Name resolution inside and outside the domain
**Ports:** 53 (UDP for queries, TCP for zone transfers and large responses)

In a Windows domain, DNS is deeply integrated with AD. All AD service locations (KDC, LDAP, Global Catalog) are published as SRV records. The DC is typically also the DNS server.

**DNS-based attacks:**
- **ADIDNS poisoning:** AD-integrated DNS stores records in AD — any authenticated user can create DNS records in some configurations. Creating a `*` (wildcard) DNS record that resolves to the attacker's machine redirects all unresolved hostnames to the attacker — enabling mass NTLM capture without Responder.
- **DNS zone transfer:** If zone transfers are enabled (misconfiguration), a single query dumps every hostname and IP in the domain.
- **DNS as a C2 channel:** Malware encodes C2 traffic in DNS TXT or A record queries — bypasses HTTP/HTTPS filtering.

### 11.8 LLMNR / NBT-NS / mDNS

**LLMNR (Link-Local Multicast Name Resolution):** RFC 4795, Windows Vista+. UDP port 5355. Multicast query to the local subnet when DNS fails.
**NBT-NS (NetBIOS Name Service):** Legacy, UDP port 137. Broadcast-based name resolution.
**mDNS (Multicast DNS):** RFC 6762, UDP port 5353. Used by modern Windows and macOS.

All three are poisonable — an attacker on the same subnet can respond to any broadcast query and capture NTLM authentication attempts. Responder handles all three simultaneously.

**Why these still exist:** Disabling LLMNR/NBT-NS breaks some legacy applications and name resolution for devices that can't use DNS. IT teams often leave them enabled to avoid support calls.

---

## 12. The Complete K-12 Attack Chain

### Example: Lakewood Unified School District

**Environment:**
- 580 Windows endpoints, 6 servers
- 1,400 Chromebooks (staff WiFi-connected)
- Active Directory domain: `lusd.local`
- Domain Controllers: `dc01.lusd.local` (10.0.0.1), `dc02.lusd.local` (10.0.0.2)
- SIS server: `sis-server.lusd.local` (10.0.0.10) running PowerSchool on SQL Server
- File server: `fileserver01.lusd.local` (10.0.0.5)
- Staff VLAN: 10.0.1.0/24 — routes to server VLAN 10.0.0.0/24 on port 445 (flat network)
- Student VLAN: 10.1.0.0/24 — supposed to be isolated, but ACL allows port 80/443 to internet and accidentally allows 10.0.0.0/24

**Step-by-step chain:**

```
DAY 1 — INITIAL ACCESS
━━━━━━━━━━━━━━━━━━━━━━

08:47 AM — Attacker sends phishing email to jsmith@lakewood.edu
           Subject: "Your Microsoft 365 subscription requires immediate action"
           Contains link to: https://m1crosoft-login.com/lusd/sts/auth

09:12 AM — Jane Smith (3rd grade teacher) clicks the link during her prep period.
           Enters her username and password on the credential phishing page.
           Attacker captures: jsmith / Summer2024!

09:12 AM — Attacker tests credential against VPN portal.
           Valid. Attacker connects to VPN as jsmith.
           Internal IP assigned: 10.99.0.50

09:15 AM — Attacker is now inside the district network.
           jsmith is a regular teacher account. Low privileges.
```

```
DAY 1 — RECONNAISSANCE
━━━━━━━━━━━━━━━━━━━━━━

09:16 AM — Attacker runs SharpHound from a process injected into
           legitimate software on attacker's VPN-connected machine:

           LDAP query to 10.0.0.1:389
           Authenticates as jsmith
           Enumerates: 847 users, 603 computers, 47 groups

           Finds:
           - svc_powerschool (service account) — SPN: MSSQLSvc/sis-server.lusd.local:1433
             Password last set: 2018-03-14 (6 years ago)
             Member of: Domain Admins
           - helpdesk1 — member of local Administrators on all workstations
           - it.director — member of Domain Admins
           - 3 accounts with DONT_REQUIRE_PREAUTH set
           - dc01 and dc02 with Unconstrained Delegation (default for DCs)

09:18 AM — DNS enumeration against 10.0.0.1:53
           Discovers: sis-server, fileserver01, mailserver, dc01, dc02, backup01
```

```
DAY 1 — CREDENTIAL ACCESS (KERBEROASTING)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

09:19 AM — Attacker requests a TGS for svc_powerschool:
           GetUserSPNs.py lusd.local/jsmith:Summer2024! -dc-ip 10.0.0.1 -request

           KDC returns a service ticket encrypted with svc_powerschool's NTLM hash.
           Attacker saves the hash for offline cracking.

           (This generates one TGS-REQ/TGS-REP in Kerberos logs — looks like normal
           application authentication)

09:19 AM — Offline cracking begins on attacker's GPU rig:
           hashcat -m 13100 svc_powerschool.hash rockyou.txt -r best64.rule

10:47 AM — CRACK: svc_powerschool password is "Service!2018"
           svc_powerschool is a Domain Admin.
```

```
DAY 1 — DOMAIN ADMIN
━━━━━━━━━━━━━━━━━━━━

10:48 AM — Attacker authenticates to DC01 as svc_powerschool:
           psexec.py lusd.local/svc_powerschool:Service\!2018@10.0.0.1
           Shell opens on dc01.lusd.local running as SYSTEM.

10:49 AM — DCSync to extract all hashes:
           lsadump::dcsync /domain:lusd.local /all /csv

           Output: 847 accounts, 847 NTLM hashes
           Includes: krbtgt hash, it.director hash, Administrator hash

10:51 AM — Golden Ticket created:
           krbtgt NTLM: 0e9d7d5b5c9d1e7a8f3e2b1c4d6e8f2a
           Golden Ticket forged for "Administrator" with 10-year validity

10:52 AM — Attacker exits the DC. VPN connection drops.
           Golden Ticket stored offline. Attacker now has persistent Domain Admin
           access that will survive password resets for 10 years.
```

```
WEEKS 2-6 — SILENT OPERATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Attacker reconnects periodically using Golden Ticket.
No VPN needed — Golden Ticket can be presented from any internet-connected machine.

- Connects to SQL Server on sis-server (10.0.0.10:1433) using svc_powerschool credentials
  Queries: SELECT * FROM Students — 6,200 student records
  Exfiltrates via HTTPS to attacker's server over 3 weeks

- Maps all file shares on fileserver01
  Copies: HR records, legal documents, staff personnel files, audit reports

- Installs persistent backdoor via WMI event subscription on dc01
  (survives reboots, generates no logs)

- Discovers backup01 — Veeam backup server
  Enumerates backup jobs, documents backup schedule
  Plans to target backups first on attack day
```

```
DAY 47 — RANSOMWARE DEPLOYMENT (5:30 AM, Saturday)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

05:30 AM — Attacker reconnects using Golden Ticket
05:31 AM — Connects to backup01, disables Veeam services, deletes all backup jobs
           Wipes backup storage: 3 years of backups deleted in 4 minutes

05:35 AM — Creates new GPO linked to domain root:
           Startup script: downloads ransomware binary from CDN URL (HTTPS)
           Executes: LockBit 3.0 encryptor with district-specific extension .lusd

05:36 AM — Forces immediate Group Policy update on all online machines:
           Invoke-GPUpdate -Target Computer -Force

05:37 AM — LockBit begins executing on 580 Windows machines simultaneously
           Average encryption time per machine: 8 minutes

05:45 AM — Domain Controllers, file server, SIS server encrypted
           sis-server: PowerSchool database encrypted, inaccessible
           fileserver01: All staff documents encrypted

06:15 AM — IT director arrives, sees ransom note on screen:
           "All files on your network have been encrypted.
            Send 2.5 BTC to [address] for the decryption key.
            You have 72 hours. All student data has been exfiltrated.
            We will publish it if you do not pay."
```

**Total timeline from phishing email to complete district encryption: 47 days.**

---

## 13. How PathDefend Detects Each Phase

PathDefend cannot prevent attacks, but it maps the conditions that make each phase possible — the edges and nodes that an attacker needs to traverse. Each detected condition is an attack path.

| Attack Phase | What PathDefend Detects | Data Source |
|-------------|------------------------|-------------|
| Initial Access — VPN | Unpatched VPN appliance (high CVSS CVE) | Tenable / Qualys |
| Initial Access — exposed services | Internet-facing machines with critical CVEs | Defender / Tenable |
| Reconnaissance — flat network | Student VLAN → server VLAN reachability on port 445 | Meraki / FortiGate |
| Credential Access — Kerberoasting | Service accounts with SPNs and old passwords, member of privileged groups | Active Directory |
| Credential Access — AS-REP Roasting | Accounts with DONT_REQUIRE_PREAUTH | Active Directory |
| Credential Access — LSASS dump | Admin accounts with sessions on multiple machines (AD + Defender data) | Defender / AD |
| Lateral Movement — SMB | Which machines can reach which servers on port 445 | Meraki / FortiGate |
| Lateral Movement — RDP | Port 3389 connections between VLANs | Meraki / FortiGate |
| Privilege Escalation | Service accounts in Domain Admins | Active Directory |
| Privilege Escalation | Unconstrained Delegation configured on non-DC machines | Active Directory |
| Impact — SIS server | Path from staff network to SIS server:1433 + CVE on SIS server | Tenable + Meraki |
| Impact — flat network ransomware spread | Single-source machine that can reach all other machines on 445 | Meraki |

**The K-12 attack path AP-K12-002** (Vendor VPN → Ransomware / PowerSchool) in PathDefend specifically captures:
1. A CVE ≥ 7.0 present on any internet-facing asset (the VPN or perimeter appliance)
2. A connection path from that asset through the network to the SIS server
3. The SIS server being reachable on a database port (1433 for SQL Server, 5432 for PostgreSQL)

**The K-12 attack path AP-K12-001** (Phishing → AD → FERPA Data Breach) captures:
1. Any staff endpoint reachable from the internet or from untrusted VLANs
2. That endpoint having SMB/RDP access to a Domain Controller
3. The Domain Controller having SMB/RDP access to the SIS or file server

**What PathDefend cannot detect without AD data:**
- Which accounts are in Domain Admins
- Which service accounts have SPNs and old passwords
- Which accounts have DONT_REQUIRE_PREAUTH
- ACL misconfigurations
- AdminSDHolder backdoors

This is precisely why the Active Directory parser and the Collector's AD collection are critical. Without AD data, PathDefend sees the network topology. With AD data, it sees the identity layer — and identity is how attackers move through the network.

---

*Document version: 1.0 — 2026-07-13*
*For internal use, chatbot context, and sales engineering reference.*
