"""
PathDefend Knowledge Package Schema
------------------------------------
Defines the contract between the Local Stack and PathDefend Cloud.

PRIVACY RULES (enforced at serialization):
- No hostnames, IPs, usernames, emails, internal names
- Only pseudonymous IDs (PD_ASSET_*), CVEs, MITRE techniques,
  ontology structure, risk scores, technology labels
"""

from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Canonical asset / node types
# ---------------------------------------------------------------------------

class NodeType(str, Enum):
    internet   = "Internet"
    endpoint   = "Endpoint"
    server     = "Server"
    application = "Application"
    database   = "Database"
    identity   = "Identity"
    cloud      = "Cloud"
    ot         = "OT"
    container  = "Container"
    kubernetes = "Kubernetes"


class EdgeType(str, Enum):
    rdp      = "RDP"
    smb      = "SMB"
    ssh      = "SSH"
    ldap     = "LDAP"
    kerberos = "Kerberos"
    https    = "HTTPS"
    sql      = "SQL"
    trust    = "Trust"
    http     = "HTTP"
    api      = "API"


class Platform(str, Enum):
    windows = "Windows"
    linux   = "Linux"
    macos   = "macOS"
    network = "Network"
    cloud   = "Cloud"
    unknown = "Unknown"


class Severity(str, Enum):
    critical = "Critical"
    high     = "High"
    medium   = "Medium"
    low      = "Low"
    info     = "Info"


# ---------------------------------------------------------------------------
# Canonical input models (post-normalization, pre-pseudonymization)
# ---------------------------------------------------------------------------

class CanonicalAsset(BaseModel):
    """Normalized asset — still contains real identifier at this stage."""
    raw_id: str                          # original identifier from source tool
    asset_type: NodeType
    platform: Platform = Platform.unknown
    os_version: Optional[str] = None
    technology_stack: list[str] = []     # e.g. ["IIS", "MSSQL", "Windows Server"]
    is_internet_facing: bool = False
    criticality: Severity = Severity.medium
    ip_address: Optional[str] = None     # internal IP — used for cross-scan graph correlation
    display_name: Optional[str] = None  # human-readable name (hostname, device name, etc.)


class CanonicalVuln(BaseModel):
    raw_asset_id: str
    asset_ip: Optional[str] = None       # IP for cross-scan correlation
    cve: str                             # e.g. CVE-2024-12345
    cvss: float
    severity: str = "medium"             # critical/high/medium/low/info
    exploitability: float = 0.0
    is_kev: bool = False                 # CISA Known Exploited Vulnerability
    name: str = ""                       # vuln display name
    port: int = 0                        # affected port
    plugin_id: str = ""                  # scanner plugin ID


class CanonicalAlert(BaseModel):
    raw_asset_id: str
    asset_ip: Optional[str] = None       # IP for cross-scan correlation
    mitre_technique: str                 # e.g. T1003 (first/primary technique)
    mitre_techniques: list[str] = []     # all techniques from this alert (replaces single)
    title: Optional[str] = None          # human-readable alert title (e.g. "Suspicious PowerShell execution")
    category: str                        # e.g. "Credential Access" (MITRE tactic)
    severity: Severity
    confidence: float = 1.0             # 0.0–1.0
    source_alert_id: Optional[str] = None  # native alert ID from source tool (alertId, detection_id, etc.)
    detected_at: Optional[str] = None   # ISO timestamp when alert was first detected by source tool


class CanonicalConnection(BaseModel):
    source_raw_id: str
    target_raw_id: str
    edge_type: EdgeType
    port: int = 0
    is_bidirectional: bool = False
    session_time: Optional[str] = None   # ISO timestamp from the flow log row


# ---------------------------------------------------------------------------
# Pseudonymized graph models (safe to use in knowledge package)
# ---------------------------------------------------------------------------

class OntologyNode(BaseModel):
    pd_id: str                           # e.g. PD_ASSET_8F4A1C
    node_type: NodeType
    platform: Platform
    technology_stack: list[str] = []
    is_internet_facing: bool = False
    criticality: Severity = Severity.medium
    vuln_count: int = 0
    max_cvss: float = 0.0
    has_kev: bool = False
    alert_techniques: list[str] = []     # MITRE techniques observed on this node


class OntologyEdge(BaseModel):
    source_pd_id: str
    target_pd_id: str
    edge_type: EdgeType
    is_bidirectional: bool = False


class OntologyStats(BaseModel):
    node_count: int
    edge_count: int
    internet_facing_count: int
    node_type_distribution: dict[str, int]  # {"Endpoint": 120, "Server": 45, ...}
    edge_type_distribution: dict[str, int]


# ---------------------------------------------------------------------------
# Attack path models
# ---------------------------------------------------------------------------

class AttackPathStep(BaseModel):
    pd_id: str
    node_type: NodeType
    edge_to_next: Optional[EdgeType] = None
    techniques_at_node: list[str] = []  # MITRE techniques
    cves_exploited: list[str] = []


class AttackPath(BaseModel):
    path_id: str                         # local UUID, not transmitted
    entry_point_type: NodeType
    target_type: NodeType
    target_criticality: Severity
    steps: list[AttackPathStep]
    hop_count: int
    risk_score: float                    # 0.0–10.0
    mitre_techniques: list[str]
    cves_involved: list[str]
    technology_stack: list[str]


# ---------------------------------------------------------------------------
# Pattern models (collapsed attack paths)
# ---------------------------------------------------------------------------

class AttackPattern(BaseModel):
    pattern_id: str                      # e.g. AP-001
    frequency: int                       # how many paths collapsed into this
    risk_score: float
    entry_point_type: NodeType
    target_type: NodeType
    hop_count_avg: float
    mitre_techniques: list[str]
    cves: list[str]
    technology_stack: list[str]
    edge_sequence: list[EdgeType]        # abstract edge type sequence


# ---------------------------------------------------------------------------
# Knowledge Package — the final anonymized upload payload
# ---------------------------------------------------------------------------

class KnowledgePackage(BaseModel):
    """
    Anonymized intelligence package sent from Local Stack to PathDefend Cloud.
    Contains ZERO customer-identifying information.
    """
    # Metadata
    package_id: str
    tenant_id: str                       # PathDefend tenant ID (not internal customer ID)
    generated_at: datetime
    local_stack_version: str = "1.0.0"

    # Ontology summary (no asset identifiers)
    ontology_stats: OntologyStats

    # Attack patterns (collapsed, anonymized)
    attack_patterns: list[AttackPattern]

    # Global threat intelligence
    mitre_techniques: list[str]          # all techniques observed this run
    cves: list[str]                      # all CVEs observed
    technology_stack: list[str]          # all technologies in environment

    # Risk summary
    risk_features: dict[str, float]      # e.g. {"avg_risk": 6.2, "max_risk": 9.1}
    derived_context: dict[str, object]   # e.g. {"industry": "healthcare", "size": "large"}
