"""
Generate Tenable (Nessus) vulnerability CSV from district state.

Output headers match TenableParser.DETECT_HEADERS:
  Plugin ID, CVE, CVSS v3.0 Base Score, CVSS v2.0 Base Score, Risk,
  Host, Port, Name, Plugin Output, IPAddress

Realism model
─────────────
A real K-12 Tenable export for 320+ Windows endpoints has 800-1,400 rows.
Most CVEs come from missing cumulative updates — devices fall behind 1-3
patch cycles and accumulate 3-10 CVEs each.

Three layers are combined:

  1. Organic/permanent vulns  — from state.all_active_vulns (daily engine tracks
                                 these; patches and new discoveries flow through here)

  2. Endpoint fleet CVEs      — static background layer seeded by device FQDN hash
                                 (stable across dates; represents unmanaged long-tail)
                                 ~70% of endpoints are "in scope" for Tenable;
                                 each scanned device gets 3-8 CVEs from tiered pools

  3. Server CVEs              — 100% coverage; servers get 6-14 CVEs each, including
                                 server-class vulns (PaperCut, Exchange, AD CS, MSMQ)

Dedup: (host, cve) pairs — organic vulns already in layer 1 are not re-emitted
by layers 2/3.
"""
import random
import hashlib
from src.generators.district_state import DistrictState
from src.generators.base_generator import to_csv


# ── CVE pools ────────────────────────────────────────────────────────────────
# Format: (cve, cvss, plugin_id, port, name)
#
# Sources: real CVEs commonly unpatched in K-12 Windows fleets as of 2024-2025.
# Servers are behind 1-3 years; endpoints behind 6-18 months.

# High/Critical — Windows 10/11 endpoint vulns, appear on poorly patched machines
_ENDPOINT_HIGH_CVES: list[tuple] = [
    ("CVE-2022-30190", 7.8, 162201, 445,  "Microsoft Support Diagnostic Tool Remote Code Execution (Follina)"),
    ("CVE-2023-36884", 8.3, 180198, 445,  "Microsoft Office and Windows HTML Remote Code Execution"),
    ("CVE-2023-28252", 7.8, 174168, 445,  "Windows Common Log File System Driver Elevation of Privilege"),
    ("CVE-2024-21412", 8.1, 190028, 443,  "Internet Shortcut Files Security Feature Bypass"),
    ("CVE-2024-21338", 7.8, 190080, 445,  "Windows Kernel Elevation of Privilege"),
    ("CVE-2024-26169", 7.8, 192845, 445,  "Windows Error Reporting Service Elevation of Privilege"),
    ("CVE-2023-32049", 8.8, 177011, 443,  "Windows SmartScreen Security Feature Bypass"),
    ("CVE-2023-36036", 7.8, 183576, 445,  "Windows Cloud Files Mini Filter Driver Elevation of Privilege"),
    ("CVE-2023-29336", 7.8, 174785, 445,  "Win32k Elevation of Privilege"),
    ("CVE-2024-20697", 7.8, 189838, 445,  "Windows Libarchive Remote Code Execution"),
    ("CVE-2022-37969", 7.8, 164562, 445,  "Windows Common Log File System Driver Elevation of Privilege"),
    ("CVE-2023-23376", 7.8, 171946, 445,  "Windows Common Log File System Driver Elevation of Privilege"),
    ("CVE-2023-35311", 8.8, 179543, 443,  "Microsoft Outlook Security Feature Bypass"),
    ("CVE-2022-41082", 8.8, 162621, 443,  "Microsoft Exchange Server Remote Code Execution (ProxyNotShell)"),
    ("CVE-2023-38831", 7.8, 179992, 445,  "WinRAR Code Execution via Crafted Archive"),
]

# Medium — more broadly distributed; even relatively patched machines carry some
_ENDPOINT_MEDIUM_CVES: list[tuple] = [
    ("CVE-2022-41049", 5.4, 167280, 445,  "Windows Mark of the Web Security Feature Bypass"),
    ("CVE-2023-36761", 6.5, 181097, 445,  "Microsoft Word Information Disclosure"),
    ("CVE-2022-44698", 5.4, 168448, 443,  "Windows SmartScreen Security Feature Bypass"),
    ("CVE-2024-26185", 6.5, 192849, 445,  "Windows Compressed Folder Tampering"),
    ("CVE-2023-21563", 6.8, 170288, 445,  "BitLocker Security Feature Bypass"),
    ("CVE-2024-21306", 5.3, 190027,   0,  "Microsoft Bluetooth Driver Spoofing"),
    ("CVE-2023-36562", 4.3, 181453, 443,  "Microsoft Edge Information Disclosure"),
    ("CVE-2024-26234", 6.7, 193204, 445,  "Windows Proxy Driver Spoofing"),
    ("CVE-2022-34691", 8.1, 163483, 389,  "Active Directory Domain Services Elevation of Privilege"),
    ("CVE-2023-33134", 8.8, 178095, 443,  "Microsoft SharePoint Server Remote Code Execution"),
    ("CVE-2023-24880", 4.4, 172660, 443,  "Windows SmartScreen Security Feature Bypass"),
    ("CVE-2024-21351", 7.6, 190034, 443,  "Windows SmartScreen Security Feature Bypass"),
    ("CVE-2023-28229", 7.0, 174167, 445,  "Windows CNG Key Isolation Service Elevation of Privilege"),
    ("CVE-2022-26925", 5.9, 161752, 445,  "Windows LSA Spoofing (PetitPotam)"),
    ("CVE-2023-21752", 7.1, 170175, 445,  "Windows Backup Service Elevation of Privilege"),
]

# Server-class CVEs — Windows Server roles, K-12-relevant services
_SERVER_EXTRA_CVES: list[tuple] = [
    # PaperCut — used by nearly every K-12 district for print management
    ("CVE-2023-27350", 9.8, 173650, 9191, "PaperCut NG/MF Remote Code Execution"),
    ("CVE-2023-27351", 8.2, 173651, 9191, "PaperCut NG/MF Authentication Bypass"),
    # Active Directory / ADCS
    ("CVE-2022-26923", 8.8, 160889, 445,  "Active Directory Certificate Services Elevation of Privilege (Certifried)"),
    ("CVE-2022-34691", 8.1, 163483, 389,  "Active Directory Domain Services Elevation of Privilege"),
    ("CVE-2021-42278", 7.5, 155744, 445,  "Active Directory Domain Services Privilege Escalation"),
    ("CVE-2021-42287", 7.5, 155743, 445,  "Active Directory Domain Services Privilege Escalation"),
    # Windows MSMQ (common on school servers)
    ("CVE-2023-21554", 9.8, 174159, 1801, "Windows MSMQ Remote Code Execution (QueueJumper)"),
    ("CVE-2023-35385", 9.8, 179519, 1801, "Windows MSMQ Remote Code Execution"),
    # Exchange / mail
    ("CVE-2021-34523", 9.8, 151070, 443,  "Microsoft Exchange Server Elevation of Privilege (ProxyShell)"),
    ("CVE-2023-21529", 8.8, 170893, 443,  "Microsoft Exchange Server Remote Code Execution"),
    # IIS / Windows Server
    ("CVE-2022-35793", 8.8, 163975, 443,  "Windows Print Spooler Elevation of Privilege"),
    ("CVE-2023-28231", 8.8, 174171, 67,   "Windows DHCP Server Remote Code Execution"),
    ("CVE-2023-23415", 9.8, 172017,   0,  "Windows ICMP Remote Code Execution"),
    ("CVE-2024-26198", 8.8, 192852, 443,  "Microsoft Exchange Server Remote Code Execution"),
    # Backup software (very common in schools)
    ("CVE-2023-27532", 7.5, 173252, 9443, "Veeam Backup & Replication Authentication Bypass"),
]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _device_rng(fqdn: str) -> random.Random:
    """Stable per-device RNG — same FQDN always produces same CVE assignment."""
    seed = int(hashlib.md5(fqdn.encode()).hexdigest()[:16], 16)
    return random.Random(seed)


def _cvss_to_risk(cvss: float) -> str:
    if cvss >= 9.0: return "Critical"
    if cvss >= 7.0: return "High"
    if cvss >= 4.0: return "Medium"
    if cvss > 0:    return "Low"
    return "Info"


def _make_row(cve, cvss, plugin_id, port, name, host, ip):
    return [
        str(plugin_id),
        cve,
        str(cvss),   # CVSS v3
        "",          # CVSS v2 — blank, parser prefers v3
        _cvss_to_risk(cvss),
        host,
        str(port),
        name,
        "",          # Plugin Output
        ip,
    ]


# ── Generator ─────────────────────────────────────────────────────────────────

def generate(state: DistrictState) -> str:
    """Return Tenable CSV representing a realistic K-12 vulnerability scan."""
    headers = [
        "Plugin ID", "CVE", "CVSS v3.0 Base Score", "CVSS v2.0 Base Score",
        "Risk", "Host", "Port", "Name", "Plugin Output", "IPAddress",
    ]

    # IP lookup: fqdn → internal_ip (for cross-scan correlation)
    ip_by_fqdn: dict[str, str] = {
        srv.get("fqdn", ""): srv.get("internal_ip", "")
        for srv in state.all_servers
    }
    ip_by_fqdn.update({
        ep.get("fqdn", ""): ep.get("internal_ip", "")
        for ep in state.all_endpoints
    })

    rows: list[list] = []
    seen: set[tuple[str, str]] = set()  # (host, cve) dedup

    def emit(cve, cvss, plugin_id, port, name, host, ip=""):
        key = (host, cve)
        if key in seen:
            return
        seen.add(key)
        rows.append(_make_row(cve, cvss, plugin_id, port, name, host, ip))

    # ── Layer 1: organic / permanent vulns (state-tracked) ───────────────────
    for vuln in state.all_active_vulns:
        cve = vuln.get("cve", "")
        if not cve:
            continue
        host = vuln.get("asset_fqdn", "")
        ip   = ip_by_fqdn.get(host, "")
        emit(
            cve, vuln.get("cvss", 0.0), vuln.get("plugin_id", 0),
            vuln.get("port", 443), vuln.get("name", ""), host, ip,
        )

    # ── Layer 2: endpoint fleet CVEs (static background layer) ───────────────
    #
    # Coverage: ~70% of endpoints are reached by the Tenable scan.
    # Patch-tier model per device (seeded by device FQDN):
    #   Tier A (20%): well-patched   → 1-2 Medium only
    #   Tier B (50%): average        → 2-4 High + 2-3 Medium
    #   Tier C (30%): poorly patched → 4-8 High + 3-5 Medium
    for ep in state.all_endpoints:
        fqdn = ep.get("fqdn", "")
        ip   = ep.get("internal_ip", "")
        if not fqdn:
            continue

        rng = _device_rng(fqdn)

        # Coverage gate — 70% scanned
        if rng.random() > 0.70:
            continue

        # Assign patch tier
        tier_roll = rng.random()
        if tier_roll < 0.20:
            # Tier A — well patched, 1-2 Medium CVEs only
            n_medium = rng.randint(1, 2)
            chosen = rng.sample(_ENDPOINT_MEDIUM_CVES, min(n_medium, len(_ENDPOINT_MEDIUM_CVES)))
            for (cve, cvss, pid, port, name) in chosen:
                emit(cve, cvss, pid, port, name, fqdn, ip)

        elif tier_roll < 0.70:
            # Tier B — average, 2-4 High + 2-3 Medium
            n_high   = rng.randint(2, 4)
            n_medium = rng.randint(2, 3)
            for (cve, cvss, pid, port, name) in rng.sample(_ENDPOINT_HIGH_CVES, min(n_high, len(_ENDPOINT_HIGH_CVES))):
                emit(cve, cvss, pid, port, name, fqdn, ip)
            for (cve, cvss, pid, port, name) in rng.sample(_ENDPOINT_MEDIUM_CVES, min(n_medium, len(_ENDPOINT_MEDIUM_CVES))):
                emit(cve, cvss, pid, port, name, fqdn, ip)

        else:
            # Tier C — poorly patched, 4-8 High + 3-6 Medium
            n_high   = rng.randint(4, min(8, len(_ENDPOINT_HIGH_CVES)))
            n_medium = rng.randint(3, min(6, len(_ENDPOINT_MEDIUM_CVES)))
            for (cve, cvss, pid, port, name) in rng.sample(_ENDPOINT_HIGH_CVES, n_high):
                emit(cve, cvss, pid, port, name, fqdn, ip)
            for (cve, cvss, pid, port, name) in rng.sample(_ENDPOINT_MEDIUM_CVES, n_medium):
                emit(cve, cvss, pid, port, name, fqdn, ip)

    # ── Layer 3: server CVEs (100% coverage) ─────────────────────────────────
    #
    # Servers carry the endpoint pool PLUS server-specific CVEs.
    # They're typically more behind on patching than endpoints because
    # maintenance windows are less frequent and reboots are disruptive.
    for srv in state.all_servers:
        fqdn = srv.get("fqdn", "")
        ip   = srv.get("internal_ip", "")
        if not fqdn:
            continue

        rng = _device_rng(fqdn)

        # All servers: 5-9 High endpoint CVEs + 3-5 Medium endpoint CVEs
        n_high   = rng.randint(5, min(9, len(_ENDPOINT_HIGH_CVES)))
        n_medium = rng.randint(3, min(5, len(_ENDPOINT_MEDIUM_CVES)))
        for (cve, cvss, pid, port, name) in rng.sample(_ENDPOINT_HIGH_CVES, n_high):
            emit(cve, cvss, pid, port, name, fqdn, ip)
        for (cve, cvss, pid, port, name) in rng.sample(_ENDPOINT_MEDIUM_CVES, n_medium):
            emit(cve, cvss, pid, port, name, fqdn, ip)

        # Server-specific extras: 3-6 server-class CVEs
        n_server = rng.randint(3, min(6, len(_SERVER_EXTRA_CVES)))
        for (cve, cvss, pid, port, name) in rng.sample(_SERVER_EXTRA_CVES, n_server):
            emit(cve, cvss, pid, port, name, fqdn, ip)

    return to_csv(headers, rows)
