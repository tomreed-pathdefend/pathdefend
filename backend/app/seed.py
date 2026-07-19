"""
Seed industry templates and a test tenant into the database.
Idempotent: each section skips if data already exists.
"""
import uuid
from app.core.database import SessionLocal
from app.models.template import IndustryTemplate
from app.models.tenant import Tenant, PlanType

TEMPLATES = [
    {
        "id": "tpl-healthcare-001",
        "name": "Hospital Network",
        "industry": "healthcare",
        "description": "Typical acute-care hospital environment: EHR servers, PACS imaging, networked medical devices, and a flat clinical VLAN that enables lateral movement from compromised workstations to regulated PHI stores.",
        "graph_definition": {
            "nodes": [
                {"id": "internet",    "label": "Internet",              "type": "Internet"},
                {"id": "fw",          "label": "Perimeter Firewall",    "type": "Firewall"},
                {"id": "vpn",         "label": "Remote-Access VPN",     "type": "Server"},
                {"id": "workstation", "label": "Clinical Workstations", "type": "Endpoint"},
                {"id": "ad",          "label": "Active Directory DC",   "type": "Server"},
                {"id": "ehr",         "label": "EHR Server (Epic)",     "type": "Server"},
                {"id": "pacs",        "label": "PACS / Imaging Server", "type": "Server"},
                {"id": "meddevice",   "label": "Networked Med Devices", "type": "OT"},
                {"id": "db",          "label": "PHI Database",          "type": "Database"},
            ],
            "edges": [
                {"source": "internet",    "target": "fw",          "protocol": "HTTPS"},
                {"source": "internet",    "target": "vpn",         "protocol": "SSL-VPN"},
                {"source": "fw",          "target": "workstation",  "protocol": "HTTPS"},
                {"source": "vpn",         "target": "workstation",  "protocol": "RDP"},
                {"source": "workstation", "target": "ad",           "protocol": "Kerberos"},
                {"source": "workstation", "target": "ehr",          "protocol": "HTTPS"},
                {"source": "workstation", "target": "pacs",         "protocol": "DICOM"},
                {"source": "workstation", "target": "meddevice",    "protocol": "HL7"},
                {"source": "ehr",         "target": "db",           "protocol": "SQL"},
                {"source": "pacs",        "target": "db",           "protocol": "SQL"},
                {"source": "ad",          "target": "ehr",          "protocol": "LDAP"},
                {"source": "ad",          "target": "pacs",         "protocol": "LDAP"},
            ],
        },
        "attack_paths": [
            {
                "id": "AP-HC-001",
                "name": "Phishing → EHR Data Exfiltration",
                "severity": "critical",
                "steps": [
                    {"node": "internet",    "technique": "T1566.001", "description": "Spear-phishing email with malicious attachment"},
                    {"node": "workstation", "technique": "T1204.002", "description": "User executes malicious macro; initial access"},
                    {"node": "ad",          "technique": "T1003.001", "description": "LSASS credential dump via Mimikatz"},
                    {"node": "ehr",         "technique": "T1021.001", "description": "Lateral movement via stolen domain credentials"},
                    {"node": "db",          "technique": "T1005",     "description": "PHI data collection and staged for exfiltration"},
                ],
                "mitre_techniques": ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"],
            },
            {
                "id": "AP-HC-002",
                "name": "VPN Credential Stuffing → Ransomware",
                "severity": "critical",
                "steps": [
                    {"node": "internet",    "technique": "T1110.004", "description": "Credential stuffing against VPN portal"},
                    {"node": "vpn",         "technique": "T1078",     "description": "Valid credentials used to authenticate"},
                    {"node": "workstation", "technique": "T1021.001", "description": "RDP pivot to clinical workstation"},
                    {"node": "ad",          "technique": "T1484.001", "description": "Group Policy Object modification for persistence"},
                    {"node": "db",          "technique": "T1486",     "description": "Data encrypted for ransom across clinical systems"},
                ],
                "mitre_techniques": ["T1110.004", "T1078", "T1021.001", "T1484.001", "T1486"],
            },
            {
                "id": "AP-HC-003",
                "name": "Medical Device Pivot → Network Reconnaissance",
                "severity": "high",
                "steps": [
                    {"node": "internet",    "technique": "T1190",     "description": "Exploit public-facing medical device web interface"},
                    {"node": "meddevice",   "technique": "T1059",     "description": "Command execution on unpatched device firmware"},
                    {"node": "workstation", "technique": "T1021",     "description": "Lateral movement across flat clinical VLAN"},
                    {"node": "ehr",         "technique": "T1083",     "description": "File and directory discovery on EHR application"},
                ],
                "mitre_techniques": ["T1190", "T1059", "T1021", "T1083"],
            },
        ],
        "compliance_frameworks": ["HIPAA", "HITECH", "NIST CSF", "CIS Controls"],
        "is_public": True,
    },
    {
        "id": "tpl-finance-001",
        "name": "Regional Bank",
        "industry": "finance",
        "description": "Mid-size retail and commercial bank with core banking, SWIFT gateway, trading workstations, and internet-facing customer portal. PCI-DSS in scope for card-data environment.",
        "graph_definition": {
            "nodes": [
                {"id": "internet",   "label": "Internet",                 "type": "Internet"},
                {"id": "dmz",        "label": "DMZ / Web Tier",           "type": "Server"},
                {"id": "portal",     "label": "Customer Portal (Web)",    "type": "Application"},
                {"id": "workstation","label": "Trader Workstations",      "type": "Endpoint"},
                {"id": "ad",         "label": "Active Directory DC",      "type": "Server"},
                {"id": "core",       "label": "Core Banking System",      "type": "Server"},
                {"id": "swift",      "label": "SWIFT Alliance Gateway",   "type": "Server"},
                {"id": "cde",        "label": "Card Data Environment",    "type": "Server"},
                {"id": "db",         "label": "Transaction Database",     "type": "Database"},
            ],
            "edges": [
                {"source": "internet",    "target": "dmz",         "protocol": "HTTPS"},
                {"source": "dmz",         "target": "portal",      "protocol": "HTTPS"},
                {"source": "portal",      "target": "db",          "protocol": "SQL"},
                {"source": "internet",    "target": "workstation",  "protocol": "HTTPS"},
                {"source": "workstation", "target": "ad",           "protocol": "Kerberos"},
                {"source": "workstation", "target": "core",         "protocol": "HTTPS"},
                {"source": "workstation", "target": "swift",        "protocol": "HTTPS"},
                {"source": "core",        "target": "swift",        "protocol": "Trust"},
                {"source": "core",        "target": "db",           "protocol": "SQL"},
                {"source": "cde",         "target": "db",           "protocol": "SQL"},
                {"source": "ad",          "target": "core",         "protocol": "LDAP"},
            ],
        },
        "attack_paths": [
            {
                "id": "AP-FIN-001",
                "name": "Web App SQLi → Customer PII Theft",
                "severity": "critical",
                "steps": [
                    {"node": "internet", "technique": "T1190",     "description": "SQL injection against customer portal login"},
                    {"node": "portal",   "technique": "T1059.006", "description": "Web shell uploaded via file upload bypass"},
                    {"node": "db",       "technique": "T1005",     "description": "Bulk customer PII and account data exfiltrated"},
                ],
                "mitre_techniques": ["T1190", "T1059.006", "T1005"],
            },
            {
                "id": "AP-FIN-002",
                "name": "Business Email Compromise → SWIFT Fraud",
                "severity": "critical",
                "steps": [
                    {"node": "internet",    "technique": "T1566.002", "description": "Spear-phishing link targeting finance staff"},
                    {"node": "workstation", "technique": "T1555.003", "description": "Browser credential harvesting"},
                    {"node": "ad",          "technique": "T1003.001", "description": "Domain credential dump for privilege escalation"},
                    {"node": "swift",       "technique": "T1565.001", "description": "Fraudulent SWIFT payment instructions injected"},
                ],
                "mitre_techniques": ["T1566.002", "T1555.003", "T1003.001", "T1565.001"],
            },
            {
                "id": "AP-FIN-003",
                "name": "Supply Chain Compromise → Core Banking",
                "severity": "high",
                "steps": [
                    {"node": "internet",    "technique": "T1195.002", "description": "Trojanized update from third-party vendor"},
                    {"node": "workstation", "technique": "T1059.001", "description": "PowerShell payload executed via vendor software"},
                    {"node": "ad",          "technique": "T1484.001", "description": "GPO hijack for domain-wide persistence"},
                    {"node": "core",        "technique": "T1005",     "description": "Core banking transaction records exfiltrated"},
                ],
                "mitre_techniques": ["T1195.002", "T1059.001", "T1484.001", "T1005"],
            },
        ],
        "compliance_frameworks": ["PCI-DSS", "SOX", "GLBA", "FFIEC", "NIST CSF"],
        "is_public": True,
    },
    {
        "id": "tpl-manufacturing-001",
        "name": "Discrete Manufacturer (IT/OT)",
        "industry": "manufacturing",
        "description": "Automotive or industrial manufacturer with converged IT/OT network: corporate LAN connected to a SCADA/DCS environment via a DMZ historian. Classic IT-to-OT pivot risk.",
        "graph_definition": {
            "nodes": [
                {"id": "internet",   "label": "Internet",                  "type": "Internet"},
                {"id": "corporate",  "label": "Corporate LAN",             "type": "Endpoint"},
                {"id": "ad",         "label": "Active Directory DC",       "type": "Server"},
                {"id": "historian",  "label": "OT Historian / DMZ",        "type": "Server"},
                {"id": "hmi",        "label": "HMI / Engineering WS",     "type": "Endpoint"},
                {"id": "scada",      "label": "SCADA / DCS Controller",   "type": "OT"},
                {"id": "plc",        "label": "PLCs / Field Devices",      "type": "OT"},
                {"id": "erp",        "label": "ERP (SAP)",                 "type": "Application"},
            ],
            "edges": [
                {"source": "internet",   "target": "corporate",  "protocol": "HTTPS"},
                {"source": "corporate",  "target": "ad",         "protocol": "Kerberos"},
                {"source": "corporate",  "target": "erp",        "protocol": "HTTPS"},
                {"source": "corporate",  "target": "historian",  "protocol": "HTTPS"},
                {"source": "historian",  "target": "hmi",        "protocol": "RDP"},
                {"source": "hmi",        "target": "scada",      "protocol": "OPC-UA"},
                {"source": "scada",      "target": "plc",        "protocol": "Modbus"},
                {"source": "ad",         "target": "hmi",        "protocol": "LDAP"},
            ],
        },
        "attack_paths": [
            {
                "id": "AP-MFG-001",
                "name": "IT Phishing → OT Process Disruption",
                "severity": "critical",
                "steps": [
                    {"node": "internet",  "technique": "T1566.001", "description": "Phishing email to corporate IT user"},
                    {"node": "corporate", "technique": "T1204.002", "description": "Malicious macro drops RAT payload"},
                    {"node": "ad",        "technique": "T1003.001", "description": "Credential dump; privilege escalation to domain admin"},
                    {"node": "historian", "technique": "T1021.001", "description": "RDP to OT historian in DMZ using domain creds"},
                    {"node": "hmi",       "technique": "T1021.001", "description": "Pivot to engineering workstation"},
                    {"node": "scada",     "technique": "T1059",     "description": "Unauthorized SCADA commands alter process setpoints"},
                ],
                "mitre_techniques": ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1059"],
            },
            {
                "id": "AP-MFG-002",
                "name": "Vendor Remote Access → PLC Manipulation",
                "severity": "critical",
                "steps": [
                    {"node": "internet",  "technique": "T1133",     "description": "Compromised vendor VPN credentials used"},
                    {"node": "hmi",       "technique": "T1078",     "description": "Vendor account logs in to HMI directly"},
                    {"node": "scada",     "technique": "T1565.001", "description": "Ladder logic modified on SCADA controller"},
                    {"node": "plc",       "technique": "T1495",     "description": "Malicious firmware flashed to PLCs"},
                ],
                "mitre_techniques": ["T1133", "T1078", "T1565.001", "T1495"],
            },
        ],
        "compliance_frameworks": ["IEC 62443", "NIST SP 800-82", "NERC CIP", "CIS Controls"],
        "is_public": True,
    },
    {
        "id": "tpl-retail-001",
        "name": "Multi-Location Retailer",
        "industry": "retail",
        "description": "National brick-and-mortar retailer with POS systems at hundreds of locations, an e-commerce platform, and a centralized payment gateway. PCI-DSS card data environment is primary attack target.",
        "graph_definition": {
            "nodes": [
                {"id": "internet",   "label": "Internet",                  "type": "Internet"},
                {"id": "ecom",       "label": "E-Commerce Platform",       "type": "Application"},
                {"id": "pos",        "label": "POS Terminals (Stores)",    "type": "Endpoint"},
                {"id": "gateway",    "label": "Payment Gateway",           "type": "Server"},
                {"id": "corporate",  "label": "Corporate HQ Network",      "type": "Endpoint"},
                {"id": "ad",         "label": "Active Directory DC",       "type": "Server"},
                {"id": "cde",        "label": "Card Data Environment",     "type": "Server"},
                {"id": "db",         "label": "Customer / Order Database", "type": "Database"},
            ],
            "edges": [
                {"source": "internet",  "target": "ecom",      "protocol": "HTTPS"},
                {"source": "ecom",      "target": "gateway",   "protocol": "HTTPS"},
                {"source": "ecom",      "target": "db",        "protocol": "SQL"},
                {"source": "internet",  "target": "pos",       "protocol": "HTTPS"},
                {"source": "pos",       "target": "gateway",   "protocol": "HTTPS"},
                {"source": "gateway",   "target": "cde",       "protocol": "SQL"},
                {"source": "corporate", "target": "ad",        "protocol": "Kerberos"},
                {"source": "corporate", "target": "cde",       "protocol": "RDP"},
                {"source": "ad",        "target": "pos",       "protocol": "LDAP"},
            ],
        },
        "attack_paths": [
            {
                "id": "AP-RET-001",
                "name": "POS RAM Scraping → Mass Card Theft",
                "severity": "critical",
                "steps": [
                    {"node": "internet",  "technique": "T1566.001", "description": "Phishing targeting store IT administrator"},
                    {"node": "corporate", "technique": "T1204.002", "description": "Trojan installs persistent backdoor"},
                    {"node": "ad",        "technique": "T1003",     "description": "Credential theft for lateral movement to store VLANs"},
                    {"node": "pos",       "technique": "T1055",     "description": "POS RAM-scraping malware injected into payment process"},
                    {"node": "gateway",   "technique": "T1041",     "description": "Bulk card track data exfiltrated via C2 channel"},
                ],
                "mitre_techniques": ["T1566.001", "T1204.002", "T1003", "T1055", "T1041"],
            },
            {
                "id": "AP-RET-002",
                "name": "E-Commerce Web Skimming",
                "severity": "high",
                "steps": [
                    {"node": "internet", "technique": "T1195.002", "description": "Malicious JavaScript injected via compromised CDN/third-party"},
                    {"node": "ecom",     "technique": "T1185",     "description": "Skimmer captures card data at browser checkout"},
                    {"node": "internet", "technique": "T1041",     "description": "Card data exfiltrated to attacker-controlled endpoint"},
                ],
                "mitre_techniques": ["T1195.002", "T1185", "T1041"],
            },
        ],
        "compliance_frameworks": ["PCI-DSS", "GDPR", "CCPA", "NIST CSF"],
        "is_public": True,
    },
    {
        "id": "tpl-government-001",
        "name": "Federal / State Agency",
        "industry": "government",
        "description": "Civil government agency with classified and unclassified (CUI) network segments, internet-facing services, and remote workforce. FedRAMP-authorized cloud used for unclassified workloads.",
        "graph_definition": {
            "nodes": [
                {"id": "internet",    "label": "Internet",                    "type": "Internet"},
                {"id": "dmz",         "label": "Citizen-Facing Portal (DMZ)", "type": "Server"},
                {"id": "workstation", "label": "Unclassified Workstations",   "type": "Endpoint"},
                {"id": "ad",          "label": "Active Directory DC",         "type": "Server"},
                {"id": "email",       "label": "Government Email Server",     "type": "Server"},
                {"id": "cloud",       "label": "FedRAMP Cloud (Unclass)",     "type": "Cloud"},
                {"id": "classified",  "label": "Classified Network (NIPRNet)","type": "Server"},
                {"id": "db",          "label": "CUI / Records Database",      "type": "Database"},
            ],
            "edges": [
                {"source": "internet",    "target": "dmz",        "protocol": "HTTPS"},
                {"source": "dmz",         "target": "db",         "protocol": "SQL"},
                {"source": "internet",    "target": "workstation", "protocol": "HTTPS"},
                {"source": "workstation", "target": "ad",          "protocol": "Kerberos"},
                {"source": "workstation", "target": "email",       "protocol": "HTTPS"},
                {"source": "workstation", "target": "cloud",       "protocol": "HTTPS"},
                {"source": "workstation", "target": "classified",  "protocol": "Trust"},
                {"source": "ad",          "target": "workstation", "protocol": "LDAP"},
                {"source": "cloud",       "target": "db",          "protocol": "SQL"},
            ],
        },
        "attack_paths": [
            {
                "id": "AP-GOV-001",
                "name": "Nation-State Spear Phishing → CUI Exfiltration",
                "severity": "critical",
                "steps": [
                    {"node": "internet",    "technique": "T1566.001", "description": "Targeted spear-phishing to senior agency staff"},
                    {"node": "workstation", "technique": "T1204.002", "description": "Zero-day exploit in Office document grants code execution"},
                    {"node": "ad",          "technique": "T1558.003", "description": "Kerberoasting to extract service account hashes"},
                    {"node": "email",       "technique": "T1114.002", "description": "Mailbox delegation used to read classified communications"},
                    {"node": "db",          "technique": "T1005",     "description": "CUI database records staged and exfiltrated"},
                ],
                "mitre_techniques": ["T1566.001", "T1204.002", "T1558.003", "T1114.002", "T1005"],
            },
            {
                "id": "AP-GOV-002",
                "name": "Cloud Misconfiguration → Public Data Exposure",
                "severity": "high",
                "steps": [
                    {"node": "internet", "technique": "T1526",     "description": "Attacker enumerates cloud storage via public APIs"},
                    {"node": "cloud",    "technique": "T1530",     "description": "Misconfigured S3/blob bucket exposes CUI documents"},
                    {"node": "db",       "technique": "T1005",     "description": "Agency records downloaded without authentication"},
                ],
                "mitre_techniques": ["T1526", "T1530", "T1005"],
            },
            {
                "id": "AP-GOV-003",
                "name": "Software Supply Chain → Network Backdoor",
                "severity": "critical",
                "steps": [
                    {"node": "internet",    "technique": "T1195.002", "description": "Trojanized software update from trusted vendor (SolarWinds-style)"},
                    {"node": "workstation", "technique": "T1072",     "description": "Backdoored agent installed across agency endpoints"},
                    {"node": "ad",          "technique": "T1484",     "description": "Domain-wide persistence via GPO modification"},
                    {"node": "classified",  "technique": "T1090.003", "description": "Multi-hop proxy tunnels data out through unclassified segment"},
                ],
                "mitre_techniques": ["T1195.002", "T1072", "T1484", "T1090.003"],
            },
        ],
        "compliance_frameworks": ["FedRAMP", "NIST 800-53", "FISMA", "CMMC", "CIS Controls"],
        "is_public": True,
    },
    {
        "id": "tpl-k12-001",
        "name": "K-12 School District",
        "industry": "education",
        "description": "Public school district with a Student Information System, Active Directory, staff and student endpoints, Chromebook MDM, an LMS, and third-party vendor VPN access. FERPA-regulated student data is the primary target. Mirrors attack patterns from the December 2024 PowerSchool breach and CISA K-12 advisories.",
        "graph_definition": {
            "nodes": [
                {"id": "internet",       "label": "Internet",                        "type": "Internet"},
                {"id": "fw",             "label": "Perimeter Firewall",              "type": "Firewall"},
                {"id": "vendor_vpn",     "label": "Vendor / Third-Party VPN",        "type": "Server"},
                {"id": "staff_laptop",   "label": "Staff Laptops",                   "type": "Endpoint"},
                {"id": "student_device", "label": "Student Devices",                 "type": "Endpoint"},
                {"id": "chromebook_mdm", "label": "Chromebook MDM (Google Admin)",   "type": "Server"},
                {"id": "ad",             "label": "Active Directory DC",             "type": "Server"},
                {"id": "lms",            "label": "LMS (Canvas / Schoology)",        "type": "Application"},
                {"id": "sis",            "label": "Student Information System (SIS)","type": "Server"},
                {"id": "file_server",    "label": "District File Server / NAS",      "type": "Server"},
                {"id": "db",             "label": "FERPA Student Records DB",        "type": "Database"},
            ],
            "edges": [
                {"source": "internet",       "target": "fw",             "protocol": "HTTPS"},
                {"source": "internet",       "target": "vendor_vpn",     "protocol": "SSL-VPN"},
                {"source": "fw",             "target": "staff_laptop",   "protocol": "HTTPS"},
                {"source": "fw",             "target": "student_device", "protocol": "HTTPS"},
                {"source": "vendor_vpn",     "target": "sis",            "protocol": "HTTPS"},
                {"source": "vendor_vpn",     "target": "file_server",    "protocol": "SMB"},
                {"source": "staff_laptop",   "target": "ad",             "protocol": "Kerberos"},
                {"source": "staff_laptop",   "target": "sis",            "protocol": "HTTPS"},
                {"source": "staff_laptop",   "target": "lms",            "protocol": "HTTPS"},
                {"source": "staff_laptop",   "target": "file_server",    "protocol": "SMB"},
                {"source": "student_device", "target": "lms",            "protocol": "HTTPS"},
                {"source": "student_device", "target": "chromebook_mdm", "protocol": "HTTPS"},
                {"source": "chromebook_mdm", "target": "ad",             "protocol": "LDAP"},
                {"source": "ad",             "target": "sis",            "protocol": "LDAP"},
                {"source": "ad",             "target": "lms",            "protocol": "LDAP"},
                {"source": "ad",             "target": "file_server",    "protocol": "SMB"},
                {"source": "sis",            "target": "db",             "protocol": "SQL"},
                {"source": "lms",            "target": "db",             "protocol": "SQL"},
            ],
        },
        "attack_paths": [
            {
                "id": "AP-K12-001",
                "name": "Staff Phishing → AD → FERPA Data Breach",
                "severity": "critical",
                "steps": [
                    {"node": "internet",     "technique": "T1566.001", "description": "Spear-phishing email targeting district staff (payroll, IT, or admin)"},
                    {"node": "staff_laptop", "technique": "T1204.002", "description": "Malicious attachment executed; initial access established"},
                    {"node": "ad",           "technique": "T1003.001", "description": "LSASS credential dump via Mimikatz; domain credentials harvested"},
                    {"node": "sis",          "technique": "T1021.001", "description": "Lateral movement to SIS using stolen domain admin credentials"},
                    {"node": "db",           "technique": "T1005",     "description": "Bulk export of FERPA-protected student records (names, DOBs, grades, IEPs)"},
                ],
                "mitre_techniques": ["T1566.001", "T1204.002", "T1003.001", "T1021.001", "T1005"],
            },
            {
                "id": "AP-K12-002",
                "name": "Vendor VPN → Ransomware (PowerSchool-style)",
                "severity": "critical",
                "steps": [
                    {"node": "internet",    "technique": "T1133",     "description": "Attacker authenticates via compromised vendor VPN credentials (no MFA)"},
                    {"node": "vendor_vpn",  "technique": "T1078",     "description": "Valid vendor account grants access to district internal network"},
                    {"node": "sis",         "technique": "T1190",     "description": "Vendor maintenance access used to reach SIS maintenance portal"},
                    {"node": "db",          "technique": "T1486",     "description": "Ransomware encrypts FERPA database; student records held hostage"},
                    {"node": "file_server", "technique": "T1486",     "description": "District file shares encrypted — operational disruption district-wide"},
                ],
                "mitre_techniques": ["T1133", "T1078", "T1190", "T1486"],
            },
            {
                "id": "AP-K12-003",
                "name": "Unpatched SIS → Direct Database Dump",
                "severity": "critical",
                "steps": [
                    {"node": "internet", "technique": "T1190",     "description": "Public exploit against unpatched SIS web application (CVE in PowerSchool/Skyward)"},
                    {"node": "sis",      "technique": "T1059.004",  "description": "Command injection on SIS application server; web shell deployed"},
                    {"node": "db",       "technique": "T1005",      "description": "Direct SQL dump of all student records without authentication bypass"},
                ],
                "mitre_techniques": ["T1190", "T1059.004", "T1005"],
            },
            {
                "id": "AP-K12-004",
                "name": "Student Device → Administrative Network Pivot",
                "severity": "high",
                "steps": [
                    {"node": "student_device", "technique": "T1566",     "description": "Student device compromised via malicious link or peer-shared file"},
                    {"node": "chromebook_mdm", "technique": "T1078",     "description": "MDM admin credentials harvested from device policy cache"},
                    {"node": "ad",             "technique": "T1021",     "description": "MDM-AD trust abused to pivot into administrative network segment"},
                    {"node": "sis",            "technique": "T1083",     "description": "Discovery and unauthorized access to SIS administrative interface"},
                ],
                "mitre_techniques": ["T1566", "T1078", "T1021", "T1083"],
            },
        ],
        "compliance_frameworks": ["FERPA", "NIST CSF", "CISA K-12", "CIS Controls"],
        "is_public": True,
    },
]


TEST_TENANT_ID = "tenant-test-00000000-0000-0000-0000-000000000001"


def _seed_templates(db):
    inserted = 0
    for data in TEMPLATES:
        if not db.query(IndustryTemplate).filter(IndustryTemplate.id == data["id"]).first():
            db.add(IndustryTemplate(**data))
            inserted += 1
    if inserted:
        db.commit()
        print(f"[seed] Inserted {inserted} new industry template(s).")
    else:
        print("[seed] All templates already present — skipping.")


def _seed_test_tenant(db):
    if db.query(Tenant).filter(Tenant.id == TEST_TENANT_ID).first():
        print("[seed] Test tenant already present — skipping.")
        return
    db.add(Tenant(
        id=TEST_TENANT_ID,
        name="PathDefend Test Account",
        slug="test",
        plan=PlanType.pro,
        is_active=True,
    ))
    db.commit()
    print(f"[seed] Created test tenant {TEST_TENANT_ID}.")


def seed():
    db = SessionLocal()
    try:
        _seed_templates(db)
        _seed_test_tenant(db)
    finally:
        db.close()


if __name__ == "__main__":
    seed()
