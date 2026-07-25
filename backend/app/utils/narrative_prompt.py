"""
Narrative prompt builder for attack path AI explanations.

Assembles a structured Claude prompt from live path data so the narrative
is grounded in real asset names, CVE IDs, and alert technique IDs.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# ── K-12 pattern metadata ────────────────────────────────────────────────────

_K12_NAMES: dict[str, str] = {
    "AP-K12-001": "Phishing → Active Directory Compromise",
    "AP-K12-002": "Vendor VPN → Ransomware / PowerSchool SIS",
    "AP-K12-003": "Unpatched SIS Server — Direct Exploitation",
    "AP-K12-004": "Student Device → Administrative Pivot",
    "AP-K12-005": "Identity-Based Lateral Movement",
    "AP-K12-006": "Internet-Facing Service → Critical Target",
    "AP-K12-007": "Endpoint → Critical Target (High-CVSS)",
}

# Patterns that reference the PowerSchool breach in prompts
_POWERSCHOOL_PATTERNS = {"AP-K12-002", "AP-K12-003", "AP-K12-004"}


@dataclass
class NarrativeRequest:
    """Decoded from the POST body; passed into build_narrative_prompt()."""
    pattern_id: str
    entry: str
    target: str
    entry_count: int
    intermediate_nodes: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    entry_assets: list[dict] = field(default_factory=list)
    # Enriched after construction by the endpoint
    node_cves: dict[str, list[dict]] = field(default_factory=dict)   # node_key → [{cve, cvss, name}]
    node_alerts: dict[str, list[dict]] = field(default_factory=dict) # node_key → [{technique, category}]
    # Tenant context
    district_name: str = "the district"
    student_count: int = 0
    staff_count: int = 0
    internet_facing: bool = False


def _cves_block(cves: list[dict]) -> str:
    if not cves:
        return "none"
    parts = []
    for c in cves[:3]:
        cvss = c.get("cvss") or c.get("cvss_score", "")
        label = f"{c['cve']} (CVSS {cvss})" if cvss else c["cve"]
        parts.append(label)
    if len(cves) > 3:
        parts.append(f"+{len(cves) - 3} more")
    return ", ".join(parts)


def _alerts_block(alerts: list[dict]) -> str:
    if not alerts:
        return "none"
    techniques = list({a["technique"] for a in alerts if a.get("technique")})[:4]
    if not techniques:
        return "none"
    return ", ".join(techniques) + (f" (+{len(alerts) - len(techniques)} more)" if len(alerts) > len(techniques) else "")


def _step_block(index: int, role: str, node_key: str, cves: list[dict], alerts: list[dict]) -> str:
    cves_str = _cves_block(cves)
    alerts_str = _alerts_block(alerts)
    lines = [
        f"[STEP:{index}:{role}]",
        f"NODE: {node_key}",
        f"CVEs: {cves_str}",
        f"Alerts: {alerts_str}",
        "HEADLINE: <8 words max>",
        "BODY: <2–4 sentences>",
        "[/STEP]",
    ]
    return "\n".join(lines)


def build_narrative_prompt(req: NarrativeRequest) -> str:
    """Return the full prompt string to send to Claude."""
    pattern_name = _K12_NAMES.get(req.pattern_id, req.pattern_id)
    ref_powerschool = req.pattern_id in _POWERSCHOOL_PATTERNS

    # Build per-node data
    entry_cves = req.node_cves.get(req.entry, [])
    entry_alerts = req.node_alerts.get(req.entry, [])
    target_cves = req.node_cves.get(req.target, [])
    target_alerts = req.node_alerts.get(req.target, [])

    # Entry asset sample (up to 3 names)
    entry_asset_sample = ""
    if req.entry_assets:
        names = [a.get("name", "") for a in req.entry_assets[:3] if a.get("name")]
        if names:
            entry_asset_sample = f" (e.g. {', '.join(names)})"

    # Intermediate node blocks
    intermediate_blocks: list[str] = []
    for i, node in enumerate(req.intermediate_nodes):
        cves = req.node_cves.get(node, [])
        alerts = req.node_alerts.get(node, [])
        intermediate_blocks.append(_step_block(i + 1, "pivot", node, cves, alerts))

    # Step index offsets
    target_index = 1 + len(req.intermediate_nodes)

    # Format techniques
    techniques_str = ", ".join(req.techniques) if req.techniques else "none identified"

    powerschool_rule = (
        "- Reference the December 2024 PowerSchool breach BY NAME when describing the path — "
        "this is the same attack chain used in that breach.\n"
        if ref_powerschool else ""
    )

    district_line = req.district_name
    if req.student_count:
        district_line += f" ({req.student_count:,} students"
        if req.staff_count:
            district_line += f", {req.staff_count:,} staff"
        district_line += ")"

    prompt = f"""\
You are a K-12 cybersecurity analyst explaining an attack path to an IT Director.
Write a step-by-step narrative for the following confirmed attack path.

RULES:
- Use plain English. No jargon the IT Director would not already know.
- Name real assets (use the actual hostnames and IPs provided).
- Cite actual CVEs, counts, and alert technique IDs where provided.
{powerschool_rule}\
- Each step body: 2–4 sentences. Specific. No padding.
- Board Brief: 2 sentences. Written for a school board member with zero IT background. Must convey urgency and the specific fix.
- Grant Note: 1 sentence. Name the grant program (SLCGP or E-Rate Category 2) and the specific priority or category that applies.

ATTACK PATH: {req.pattern_id} — {pattern_name}
ENTRY: {req.entry_count} device{'' if req.entry_count == 1 else 's'} on {req.entry}{entry_asset_sample} (internet-facing: {str(req.internet_facing).lower()})
ENTRY CVEs: {_cves_block(entry_cves)}
ENTRY Alerts: {_alerts_block(entry_alerts)}
INTERMEDIATE HOPS: {', '.join(req.intermediate_nodes) if req.intermediate_nodes else 'none (direct)'}
TARGET: {req.target}
TARGET CVEs: {_cves_block(target_cves)}
TARGET Alerts: {_alerts_block(target_alerts)}
TECHNIQUES: {techniques_str}
DISTRICT: {district_line}

Output EXACTLY this format. No prose outside the sentinels.

{_step_block(0, 'entry', req.entry, entry_cves, entry_alerts)}

{''.join(b + chr(10) + chr(10) for b in intermediate_blocks)}\
{_step_block(target_index, 'target', req.target, target_cves, target_alerts)}

[BOARD_BRIEF]
<2 sentences>
[/BOARD_BRIEF]

[GRANT_NOTE]
<1 sentence>
[/GRANT_NOTE]"""

    return prompt
