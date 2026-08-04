import json
import logging
import re

import anthropic
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from neo4j import Session as Neo4jSession
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.auth import require_analyst
from app.core.config import settings
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.models.tenant import Tenant
from app.utils.attack_path_runner import (
    _K12_NAMES,
    _K12_TECHNIQUES,
    assign_k12_pattern_id,
    ip_subnet,
    is_ip_address,
    run_attack_paths,
    serialize_node,
)
from app.utils.narrative_prompt import NarrativeRequest, build_narrative_prompt
from app.utils.template_coverage import get_tenant_coverage

logger = logging.getLogger(__name__)

router = APIRouter()


# ── Narrative streaming parser ──────────────────────────────────────────────

_RE_STEP_OPEN = re.compile(r'\[STEP:(\d+):(\w+)\]')
_RE_HEADLINE  = re.compile(r'HEADLINE:\s*(.+)\n')
_RE_BODY_START = re.compile(r'BODY:\s*')


class _NarrativeParser:
    """Stream-parses Claude's sentinel-formatted narrative into typed events."""

    def __init__(self):
        self.buf = ""
        self.state = "search"  # search|step_header|step_body|board_brief|grant_search|grant_note|done
        self.step = -1
        self.role = ""
        self.headline = ""
        self._emitted = 0  # chars already emitted from buf in streaming states

    def feed(self, chunk: str) -> list[dict]:
        self.buf += chunk
        return self._process()

    def _process(self) -> list[dict]:
        events: list[dict] = []
        changed = True
        while changed:
            changed = False

            if self.state == "search":
                m = _RE_STEP_OPEN.search(self.buf)
                bb = self.buf.find('[BOARD_BRIEF]')
                gn = self.buf.find('[GRANT_NOTE]')

                step_pos = m.start() if m else len(self.buf) + 1
                bb_pos   = bb if bb != -1 else len(self.buf) + 1
                gn_pos   = gn if gn != -1 else len(self.buf) + 1

                if m and step_pos <= bb_pos and step_pos <= gn_pos:
                    self.step = int(m.group(1))
                    self.role = m.group(2)
                    self.buf = self.buf[m.end():]
                    self.state = "step_header"
                    self._emitted = 0
                    changed = True
                elif bb != -1 and bb_pos <= gn_pos:
                    self.buf = self.buf[bb + len('[BOARD_BRIEF]'):]
                    self.state = "board_brief"
                    self._emitted = 0
                    changed = True
                elif gn != -1:
                    self.buf = self.buf[gn + len('[GRANT_NOTE]'):]
                    self.state = "grant_note"
                    self._emitted = 0
                    changed = True

            elif self.state == "step_header":
                hm = _RE_HEADLINE.search(self.buf)
                if hm:
                    self.headline = hm.group(1).strip()
                    bm = _RE_BODY_START.search(self.buf, hm.end())
                    if bm:
                        events.append({
                            "type": "step_header",
                            "step_index": self.step,
                            "role": self.role,
                            "headline": self.headline,
                        })
                        self.buf = self.buf[bm.end():]
                        self.state = "step_body"
                        self._emitted = 0
                        changed = True

            elif self.state == "step_body":
                end = self.buf.find('[/STEP]')
                if end != -1:
                    body = self.buf[:end].strip()
                    if body:
                        events.append({"type": "step_chunk", "step_index": self.step, "chunk": body})
                    events.append({"type": "step_done", "step_index": self.step})
                    self.buf = self.buf[end + len('[/STEP]'):]
                    self.state = "search"
                    self._emitted = 0
                    changed = True
                else:
                    safe = max(0, len(self.buf) - len('[/STEP]'))
                    if safe > self._emitted:
                        events.append({"type": "step_chunk", "step_index": self.step, "chunk": self.buf[self._emitted:safe]})
                        self._emitted = safe

            elif self.state == "board_brief":
                end = self.buf.find('[/BOARD_BRIEF]')
                if end != -1:
                    text = self.buf[:end].strip()
                    if text:
                        events.append({"type": "board_brief_chunk", "chunk": text})
                    self.buf = self.buf[end + len('[/BOARD_BRIEF]'):]
                    self.state = "grant_search"
                    self._emitted = 0
                    changed = True
                else:
                    safe = max(0, len(self.buf) - len('[/BOARD_BRIEF]'))
                    if safe > self._emitted:
                        events.append({"type": "board_brief_chunk", "chunk": self.buf[self._emitted:safe]})
                        self._emitted = safe

            elif self.state == "grant_search":
                idx = self.buf.find('[GRANT_NOTE]')
                if idx != -1:
                    self.buf = self.buf[idx + len('[GRANT_NOTE]'):]
                    self.state = "grant_note"
                    self._emitted = 0
                    changed = True

            elif self.state == "grant_note":
                end = self.buf.find('[/GRANT_NOTE]')
                if end != -1:
                    text = self.buf[:end].strip()
                    if text:
                        events.append({"type": "grant_note_chunk", "chunk": text})
                    self.state = "done"
                else:
                    safe = max(0, len(self.buf) - len('[/GRANT_NOTE]'))
                    if safe > self._emitted:
                        events.append({"type": "grant_note_chunk", "chunk": self.buf[self._emitted:safe]})
                        self._emitted = safe

        return events


def _sse(event_type: str, data: dict) -> str:
    return f"data: {json.dumps({'type': event_type, **data})}\n\n"


# ── Narrative cache — in-process memory only, no persistence ─────────────────
# Deliberately simple for now: a plain dict on the running process. Each path
# is generated by Claude at most once per process lifetime; a redeploy or
# restart clears it. Fine today since the backend runs as a single ECS task
# (desired_count=1) — every request hits the same process. Would need a real
# store (DB-backed, keyed by a stable path ID) to survive restarts or to work
# once this service scales beyond one task.
_narrative_cache: dict[str, dict] = {}


def _narrative_cache_key(tenant_id: str, body: "NarrativeBody") -> str:
    return "|".join([
        str(tenant_id),
        body.pattern_id,
        body.entry,
        body.target,
        ",".join(sorted(body.intermediate_nodes)),
    ])


def _replay_cached_narrative(cached: dict):
    for i, step in enumerate(cached["steps"]):
        yield _sse("step_header", {"step_index": i, "role": step["role"], "headline": step["headline"]})
        if step["body"]:
            yield _sse("step_chunk", {"step_index": i, "chunk": step["body"]})
        yield _sse("step_done", {"step_index": i})
    if cached["board_brief"]:
        yield _sse("board_brief_chunk", {"chunk": cached["board_brief"]})
    if cached["grant_note"]:
        yield _sse("grant_note_chunk", {"chunk": cached["grant_note"]})
    yield _sse("done", {})


# ── Narrative request model ──────────────────────────────────────────────────

class NarrativeBody(BaseModel):
    pattern_id: str
    entry: str
    target: str
    entry_count: int = 1
    intermediate_nodes: list[str] = []
    techniques: list[str] = []
    entry_assets: list[dict] = []
    internet_facing: bool = False


@router.get("/")
def list_attack_paths(
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
    db: Session = Depends(get_db),
):
    """
    Return all attack paths found via live Neo4j graph traversal for this tenant.

    Response shape:
      {
        "paths": [...],
        "topology_confidence": "observed" | "partial" | "inferred"
      }

    When topology_confidence is "inferred", no real network telemetry has been
    uploaded. All CAN_REACH edges are derived from /24 subnet co-membership.
    Attack paths exist but carry no real signal until Meraki/FortiGate/Panorama
    data is uploaded.
    """
    coverage = get_tenant_coverage(db, member.tenant_id)
    return run_attack_paths(member.tenant_id, neo4j, db=db, coverage=coverage)


@router.get("/{scan_id}")
def get_attack_paths(
    scan_id: str,
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
):
    """Return attack paths for a scan as a node+edge graph via live Neo4j traversal."""
    nodes_map: dict[str, dict] = {}
    edges_map: dict[tuple, dict] = {}
    paths_out: list[dict] = []
    seen_patterns: set[tuple] = set()

    def _collect_path(p, cves: list[str] | None = None):
        raw_nodes: list[tuple[str, dict]] = []
        for node in p.nodes:
            props = dict(node)
            nid = props.get("id", str(node.element_id))
            raw_nodes.append((nid, serialize_node(node)))
        if not raw_nodes:
            return

        first_nid, first_data = raw_nodes[0]
        last_nid = raw_nodes[-1][0]
        entry_snap = nodes_map.get(first_nid, first_data)
        pattern_key = (
            entry_snap.get("type", ""),
            entry_snap.get("internet_facing", False),
            ip_subnet(entry_snap.get("ip_address", "")),
            last_nid,
        )
        if pattern_key in seen_patterns:
            return
        seen_patterns.add(pattern_key)

        path_node_ids = []
        for nid, data in raw_nodes:
            if nid not in nodes_map:
                nodes_map[nid] = data
            path_node_ids.append(nid)
        for rel in p.relationships:
            src = dict(rel.start_node).get("id", str(rel.start_node.element_id))
            tgt = dict(rel.end_node).get("id", str(rel.end_node.element_id))
            key = (src, tgt, rel.type)
            rel_props = dict(rel)
            proto = rel_props.get("protocol", "")
            port_val = str(rel_props.get("port", ""))
            proto_label = f"{proto}:{port_val}" if port_val and port_val not in ("", "0") else proto
            if key not in edges_map:
                edges_map[key] = {
                    "source": src, "target": tgt, "type": rel.type,
                    "protocols": [proto_label] if proto_label else [],
                }
            elif proto_label and proto_label not in edges_map[key]["protocols"]:
                edges_map[key]["protocols"].append(proto_label)
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        path_severity = max(
            (nodes_map[nid]["severity"] for nid in path_node_ids if nid in nodes_map),
            key=lambda s: sev_order.get(s, 0), default="low",
        )
        paths_out.append({
            "node_ids": path_node_ids,
            "severity": path_severity,
            "techniques": [],
            "cves": cves or [],
            "entry": nodes_map[path_node_ids[0]]["name"] if path_node_ids else "",
            "target": nodes_map[path_node_ids[-1]]["name"] if path_node_ids else "",
        })

    # Pattern 1: internet-facing → critical
    for record in neo4j.run(
        """
        MATCH path = (entry:Asset {tenant_id: $tenant_id, internet_facing: true})
              -[:CAN_REACH*1..6]->
              (target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE entry <> target
        RETURN path ORDER BY length(path) DESC LIMIT 20
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"])

    # Pattern 2: endpoint → critical
    for record in neo4j.run(
        """
        MATCH path = (entry:Asset {tenant_id: $tenant_id, type: 'Endpoint'})
              -[:CAN_REACH*1..4]->
              (target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE NOT entry.internet_facing AND NOT entry.critical AND entry <> target
        RETURN path ORDER BY length(path) DESC LIMIT 20
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"])

    # Pattern 3: internet-facing + KEV → critical
    for record in neo4j.run(
        """
        MATCH (entry:Asset {tenant_id: $tenant_id, internet_facing: true})
              -[:HAS_VULNERABILITY]->(v:Vulnerability {is_kev: true})
        MATCH path = (entry)-[:CAN_REACH*1..4]->(target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE entry <> target
        RETURN path, collect(v.cve) as cves LIMIT 10
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"], cves=list(record.get("cves", [])))

    # Pattern 4: high-CVSS (≥9.0) → critical
    for record in neo4j.run(
        """
        MATCH (entry:Asset {tenant_id: $tenant_id})-[:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE v.cvss_score >= 9.0 AND NOT entry.critical
        MATCH path = (entry)-[:CAN_REACH*1..4]->(target:Asset {tenant_id: $tenant_id, critical: true})
        WHERE entry <> target
        RETURN path, collect(v.cve) as cves LIMIT 10
        """,
        tenant_id=member.tenant_id,
    ):
        _collect_path(record["path"], cves=list(record.get("cves", [])))

    # Batch-enrich nodes with CVEs and alerts
    node_ids = list(nodes_map.keys())
    if node_ids:
        for rec in neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[:HAS_VULNERABILITY]->(v:Vulnerability)
            WHERE a.id IN $ids
            RETURN a.id AS aid,
                   collect(v.cve) AS cves,
                   collect(v.cvss_score) AS scores,
                   collect(v.name) AS names
            """,
            tid=member.tenant_id, ids=node_ids,
        ):
            nid = rec["aid"]
            if nid in nodes_map:
                nodes_map[nid]["cves"] = [
                    {"cve": c, "cvss": s, "name": n}
                    for c, s, n in zip(rec["cves"], rec["scores"], rec["names"])
                    if c
                ]

        for rec in neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})-[:TRIGGERED_ALERT]->(al:Alert)
            WHERE a.id IN $ids
            RETURN a.id AS aid,
                   collect(al.technique) AS techniques,
                   collect(al.category) AS categories,
                   collect(al.severity) AS severities
            """,
            tid=member.tenant_id, ids=node_ids,
        ):
            nid = rec["aid"]
            if nid in nodes_map:
                nodes_map[nid]["alerts"] = [
                    {"technique": t, "category": c, "severity": s}
                    for t, c, s in zip(rec["techniques"], rec["categories"], rec["severities"])
                    if t
                ]

    return {
        "scan_id": scan_id,
        "nodes": list(nodes_map.values()),
        "edges": list(edges_map.values()),
        "paths": paths_out,
    }


@router.get("/blast-radius/{node_id}")
def get_blast_radius(
    node_id: str,
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
):
    """Return all assets reachable from a compromised node."""
    result = neo4j.run(
        """
        MATCH (start:Asset {id: $node_id, tenant_id: $tenant_id})
        MATCH (start)-[:CAN_REACH|HAS_ROLE|EXPOSES|TRIGGERS*1..]->(reachable:Asset)
        RETURN DISTINCT reachable
        """,
        node_id=node_id,
        tenant_id=member.tenant_id,
    )
    nodes = [serialize_node(r["reachable"]) for r in result]
    return {"node_id": node_id, "reachable_count": len(nodes), "nodes": nodes}


@router.post("/narrative")
def stream_narrative(
    body: NarrativeBody,
    member=Depends(require_analyst()),
    neo4j: Neo4jSession = Depends(get_neo4j),
    db: Session = Depends(get_db),
):
    """
    Stream a Claude-generated step-by-step narrative for an attack path.

    Response: text/event-stream (SSE).
    Each event: data: {"type": "<event_type>", ...}

    Event types:
      step_header     — {"step_index", "role", "headline"}
      step_chunk      — {"step_index", "chunk"}
      step_done       — {"step_index"}
      board_brief_chunk — {"chunk"}
      grant_note_chunk  — {"chunk"}
      done            — {}
      error           — {"message"}
    """
    cache_key = _narrative_cache_key(member.tenant_id, body)
    cached = _narrative_cache.get(cache_key)
    if cached:
        return StreamingResponse(_replay_cached_narrative(cached), media_type="text/event-stream")

    if not settings.anthropic_api_key:
        def _no_key():
            yield _sse("error", {"message": "AI narrative not configured — missing Anthropic API key."})
        return StreamingResponse(_no_key(), media_type="text/event-stream")

    # ── Collect all node IDs in this path ─────────────────────────────────
    all_node_keys = [body.entry] + body.intermediate_nodes + [body.target]

    # ── Enrich with CVE + alert data from Neo4j ───────────────────────────
    node_cves: dict[str, list[dict]] = {}
    node_alerts: dict[str, list[dict]] = {}
    try:
        for rec in neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})
            WHERE a.name IN $names OR a.id IN $names OR a.fqdn IN $names
            OPTIONAL MATCH (a)-[:HAS_VULNERABILITY]->(v:Vulnerability)
            RETURN a.name AS aname,
                   collect(DISTINCT {cve: v.cve, cvss: v.cvss_score, name: v.name}) AS cves
            """,
            tid=member.tenant_id, names=all_node_keys,
        ):
            name = rec["aname"]
            if name:
                node_cves[name] = [c for c in rec["cves"] if c.get("cve")]

        for rec in neo4j.run(
            """
            MATCH (a:Asset {tenant_id: $tid})
            WHERE a.name IN $names OR a.id IN $names OR a.fqdn IN $names
            OPTIONAL MATCH (a)-[:TRIGGERED_ALERT]->(al:Alert)
            RETURN a.name AS aname,
                   collect(DISTINCT {technique: al.technique, category: al.category}) AS alerts
            """,
            tid=member.tenant_id, names=all_node_keys,
        ):
            name = rec["aname"]
            if name:
                node_alerts[name] = [a for a in rec["alerts"] if a.get("technique")]
    except Exception:
        logger.warning("Narrative: Neo4j enrichment failed — continuing without CVE/alert data")

    # ── Pull tenant name from DB ───────────────────────────────────────────
    tenant = db.query(Tenant).filter(Tenant.id == member.tenant_id).first()
    district_name = tenant.name if tenant else "the district"

    # ── Build prompt ──────────────────────────────────────────────────────
    req = NarrativeRequest(
        pattern_id=body.pattern_id,
        entry=body.entry,
        target=body.target,
        entry_count=body.entry_count,
        intermediate_nodes=body.intermediate_nodes,
        techniques=body.techniques,
        entry_assets=body.entry_assets,
        node_cves=node_cves,
        node_alerts=node_alerts,
        district_name=district_name,
        internet_facing=body.internet_facing,
    )
    prompt = build_narrative_prompt(req)

    # ── SSE generator ─────────────────────────────────────────────────────
    def generate():
        steps: dict[int, dict] = {}
        board_brief_parts: list[str] = []
        grant_note_parts: list[str] = []
        try:
            client = anthropic.Anthropic(api_key=settings.anthropic_api_key)
            parser = _NarrativeParser()

            with client.messages.stream(
                model="claude-sonnet-4-6",
                max_tokens=1500,
                messages=[{"role": "user", "content": prompt}],
            ) as stream:
                for text in stream.text_stream:
                    for event in parser.feed(text):
                        etype = event.get("type")
                        if etype == "step_header":
                            steps[event["step_index"]] = {
                                "role": event["role"], "headline": event["headline"], "body": "",
                            }
                        elif etype == "step_chunk" and event["step_index"] in steps:
                            steps[event["step_index"]]["body"] += event["chunk"]
                        elif etype == "board_brief_chunk":
                            board_brief_parts.append(event["chunk"])
                        elif etype == "grant_note_chunk":
                            grant_note_parts.append(event["chunk"])
                        yield _sse(event.pop("type"), event)

            # Only cache on a clean finish — a failed/partial run should be retried, not cached.
            _narrative_cache[cache_key] = {
                "steps": [steps[i] for i in sorted(steps)],
                "board_brief": "".join(board_brief_parts),
                "grant_note": "".join(grant_note_parts),
            }
            yield _sse("done", {})
        except Exception as exc:
            logger.exception("Narrative streaming failed")
            yield _sse("error", {"message": str(exc)})

    return StreamingResponse(generate(), media_type="text/event-stream")
