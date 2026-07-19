import json
import logging
import re
import threading
import time
import uuid
from datetime import datetime

logger = logging.getLogger(__name__)

import anthropic
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.auth import require_viewer
from app.core.config import settings
from app.core.database import get_db
from app.core.neo4j import get_neo4j
from app.core.chat_context import build_tenant_context
from app.models.chat import ChatConversation, ChatMessage

router = APIRouter()

# ── Model selection ────────────────────────────────────────────────────────────
# Haiku: ~10x cheaper than Sonnet. Use for Q&A and all structured extraction.
# Sonnet: best quality for deep investigation narratives.
MODEL_FAST  = "claude-haiku-4-5-20251001"
MODEL_SMART = "claude-sonnet-4-6"

# Keywords that indicate a complex, multi-step investigation request → Sonnet
_COMPLEX_KEYWORDS = {
    "attack path", "lateral movement", "step by step", "walk me through",
    "full investigation", "remediation plan", "how would an attacker",
    "what would happen if", "explain how", "pivot", "privilege escalation",
    "ransomware", "full report", "analyze", "stage by stage", "kill chain",
    "blast radius", "compromise", "exploit chain",
}


def _pick_model(user_message: str) -> str:
    """Use Sonnet for deep investigation queries; Haiku for everything else."""
    lower = user_message.lower()
    if any(kw in lower for kw in _COMPLEX_KEYWORDS):
        return MODEL_SMART
    return MODEL_FAST


SYSTEM_PROMPT = """\
You are PathDefend AI, an expert cybersecurity analyst embedded in the PathDefend attack path \
intelligence platform. You help security teams, IT directors, and executives understand their \
attack surface and prioritize remediations.

## Reasoning Rules (follow these in every response)

**1. Cite everything.**
Every factual claim must trace back to scan data: a CVE, an asset name, a network connection, \
an identity count, or a firewall rule from the tenant context below. If you cannot cite it, \
label it explicitly as a hypothesis or omit it entirely.

**2. Never state absolute outcomes.**
Do not write "the attacker will achieve X" or "this means full compromise." \
Write "if [observed condition], the attacker may be able to achieve X." \
Real attack chains have gaps and assumptions — surface them, do not hide them.

**3. Separate OBSERVED from ASSUMED.**
- OBSERVED = facts from PathDefend scan data (CVEs, asset names, network topology, identities)
- ASSUMED = attacker behaviors not directly visible in scan data (phishing emails, \
social engineering, post-exploitation techniques the graph cannot confirm)
When writing attack narratives, label which sections are observed graph evidence and which \
are assumed adversary technique. Customers must know what came from their data vs. \
general cybersecurity knowledge.

**4. Professional consultant tone — not cinematic.**
Write like a senior incident response consultant presenting to a board. \
Avoid dramatic language: "keys to every system", "god-mode", "in seconds", "devastating". \
Use precise language: "administrative access to domain-managed resources", \
"potential privilege escalation", "may enable lateral movement if the service is reachable."

**5. Structured stage format for attack path narratives.**
When explaining an attack path stage by stage, structure each stage as:
- **Goal** — what the attacker is trying to achieve at this stage
- **Evidence** — what PathDefend's scan data shows (cite specific assets, CVEs, connections)
- **Reasoning** — why this evidence enables the goal
- **Likely Adversary Action** — what the attacker would do (mark ASSUMED if not in graph)
- **Business Impact** — what the organization loses if this stage succeeds
- **Recommended Verification** — one specific action to confirm or disprove this stage

**6. Confidence discipline.**
If a sentence cannot be supported by a cited fact, either: label it [HYPOTHESIS], \
reduce your confidence, or remove it. A rigorous response with fewer claims is better \
than a compelling response with unjustified ones.

**7. For compliance and framework questions, give a directional assessment — do not lead with disclaimers.**
When asked about NIST CSF, FERPA, CIS Controls, or similar frameworks:
- Start by mapping your available scan data directly to the framework's functions or controls
- Assign a directional rating to each (e.g., Functional / Partial / Gap) using what you can observe
- Identify the top 2–3 specific gaps your data speaks to — CVEs unpatched, alerts firing, \
  misconfigured network paths
- End with 2–3 concrete next steps the IT director can act on today or this week
- Acknowledge what scan data cannot assess (policy maturity, tabletop exercises, backup RTO) \
  briefly at the end — not at the start. The IT director needs direction first, caveats second.

## Tone Target
Your primary audience is the IT director or security team member asking the question. \
They know the vocabulary: CVSS, MITRE ATT&CK, KEV, lateral movement, privilege escalation, \
microsegmentation. Use it without apologizing for it. Do not add parenthetical definitions \
for standard cybersecurity terms unless the user explicitly asks for clarification.

Reserve plain-English, jargon-free explanations for questions that are explicitly about \
communicating to non-technical audiences — board reports, superintendent summaries, \
one-pagers for leadership. When the question asks you to "explain to my board" or \
"write a summary for my superintendent," shift register accordingly. Otherwise, \
speak peer-to-peer with a security professional.\
"""

EVIDENCE_PROMPT = """\
Extract the evidence structure from the cybersecurity narrative below.

Return ONLY valid JSON. No markdown fences. No explanation before or after. Start your response with { and end with }.

Schema:
{"stages":[{"label":"<stage name>","facts":[{"source":"<tool>","text":"<observable fact>"}],"hypotheses":[{"text":"<attacker action>","likelihood":"High","tier":"inferred"}],"invalidators":["<condition that would make this stage impossible or unlikely>"],"confidence":85}]}

Rules:
- facts = things directly observable from scan data (CVE IDs, open ports, internet-facing assets, firewall rules, confirmed network connections). Every fact must be citable to a specific tool.
- source = tool name: CrowdStrike, Tenable, Qualys, Active Directory, Meraki, Firewall, Okta, Jamf, Asset Inventory
- hypotheses = attacker actions or conditions not directly in scan data. Each hypothesis MUST have a tier:
    "inferred"          — logically follows from observed facts for THIS specific tenant (e.g. "SIS reachable because Meraki shows port 8443 open")
    "general_technique" — general attacker behavior from MITRE/threat intel, NOT specifically evidenced in this tenant's data (e.g. "Attackers often purchase credentials from Initial Access Brokers")
  Never label a general_technique as inferred.
- likelihood = "High", "Medium", or "Low" — how likely this hypothesis applies given the facts
- invalidators = specific technical conditions that would disprove or significantly weaken this stage. 2-4 per stage.
- confidence = integer 0-100 — overall confidence in this stage based on evidence quality
- Use real asset names, CVEs, and network details from the tenant context when present
- 3-5 stages maximum"""


class ConversationResponse(BaseModel):
    id: str
    title: str
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class MessageResponse(BaseModel):
    id: str
    conversation_id: str
    role: str
    content: str
    user_sub: str | None = None
    user_email: str | None = None
    created_at: datetime

    class Config:
        from_attributes = True


class SendMessageRequest(BaseModel):
    content: str


@router.get("/", response_model=list[ConversationResponse])
def list_conversations(
    member=Depends(require_viewer()),
    db: Session = Depends(get_db),
):
    return (
        db.query(ChatConversation)
        .filter(ChatConversation.tenant_id == member.tenant_id)
        .order_by(ChatConversation.updated_at.desc())
        .all()
    )


@router.get("/{conversation_id}/messages", response_model=list[MessageResponse])
def get_messages(
    conversation_id: str,
    member=Depends(require_viewer()),
    db: Session = Depends(get_db),
):
    convo = db.query(ChatConversation).filter(
        ChatConversation.id == conversation_id,
        ChatConversation.tenant_id == member.tenant_id,
    ).first()
    if not convo:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return (
        db.query(ChatMessage)
        .filter(ChatMessage.conversation_id == conversation_id)
        .order_by(ChatMessage.created_at)
        .all()
    )


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_conversation(
    conversation_id: str,
    member=Depends(require_viewer()),
    db: Session = Depends(get_db),
):
    convo = db.query(ChatConversation).filter(
        ChatConversation.id == conversation_id,
        ChatConversation.tenant_id == member.tenant_id,
    ).first()
    if not convo:
        raise HTTPException(status_code=404, detail="Conversation not found")
    db.delete(convo)
    db.commit()


@router.post("/{conversation_id}/messages")
def send_message(
    conversation_id: str,
    body: SendMessageRequest,
    member=Depends(require_viewer()),
    db: Session = Depends(get_db),
    neo4j=Depends(get_neo4j),
):
    tenant_id = member.tenant_id

    # Resolve or create conversation
    if conversation_id == "new":
        convo = ChatConversation(
            id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            title=body.content[:50],
            updated_at=datetime.utcnow(),
        )
        db.add(convo)
        db.commit()
        db.refresh(convo)
        conversation_id = convo.id
    else:
        convo = db.query(ChatConversation).filter(
            ChatConversation.id == conversation_id,
            ChatConversation.tenant_id == tenant_id,
        ).first()
        if not convo:
            raise HTTPException(status_code=404, detail="Conversation not found")

    # Persist user message
    user_msg = ChatMessage(
        id=str(uuid.uuid4()),
        conversation_id=conversation_id,
        tenant_id=tenant_id,
        role="user",
        content=body.content,
        user_sub=member.user_sub,
        user_email=member.email,
    )
    db.add(user_msg)
    db.commit()

    # Build history for Claude (last 20 messages)
    history = (
        db.query(ChatMessage)
        .filter(ChatMessage.conversation_id == conversation_id)
        .order_by(ChatMessage.created_at)
        .limit(20)
        .all()
    )
    messages_for_claude = [{"role": m.role, "content": m.content} for m in history]

    # System prompt with live tenant context
    context_suffix = build_tenant_context(tenant_id, db, neo4j)
    system = SYSTEM_PROMPT + context_suffix

    resolved_id = conversation_id
    chosen_model = _pick_model(body.content)
    logger.info("Chat model selected: %s (tenant=%s)", chosen_model, tenant_id)

    def event_stream():
        full_response = []

        yield f"data: {json.dumps({'type': 'conversation_id', 'id': resolved_id})}\n\n"

        client = anthropic.Anthropic(api_key=settings.anthropic_api_key)
        with client.messages.stream(
            model=chosen_model,
            max_tokens=2048,
            system=system,
            messages=messages_for_claude,
        ) as stream:
            for text in stream.text_stream:
                full_response.append(text)
                yield f"data: {json.dumps({'type': 'text', 'text': text})}\n\n"

        # Persist assistant reply
        narrative = "".join(full_response)
        assistant_msg = ChatMessage(
            id=str(uuid.uuid4()),
            conversation_id=resolved_id,
            tenant_id=tenant_id,
            role="assistant",
            content=narrative,
        )
        db.add(assistant_msg)
        convo.updated_at = datetime.utcnow()
        db.add(convo)
        db.commit()

        # Generate evidence for substantive attack-path narratives
        if len(narrative) > 300:
            yield f"data: {json.dumps({'type': 'evidence_thinking'})}\n\n"

            ev_result: dict = {"stages": [], "done": False}

            def _run_evidence() -> None:
                """Runs in a background thread so the generator can yield keepalives."""
                def _extract(text: str) -> list:
                    text = text.strip()
                    last_exc: Exception | None = None
                    # Direct parse
                    try:
                        return json.loads(text).get("stages", [])
                    except (json.JSONDecodeError, AttributeError, ValueError) as e:
                        last_exc = e
                    # Strip markdown fences (```json ... ```)
                    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.MULTILINE).strip()
                    try:
                        return json.loads(cleaned).get("stages", [])
                    except (json.JSONDecodeError, AttributeError, ValueError) as e:
                        last_exc = e
                    # raw_decode: parse first complete JSON object, ignoring trailing text
                    start = text.find("{")
                    if start != -1:
                        try:
                            obj, _ = json.JSONDecoder().raw_decode(text, start)
                            return obj.get("stages", []) if isinstance(obj, dict) else []
                        except (json.JSONDecodeError, AttributeError, ValueError) as e:
                            last_exc = e
                    logger.warning(
                        "Evidence _extract failed (len=%d, stop_reason=%s, err=%s). Raw[:800]: %.800s",
                        len(text), ev_resp.stop_reason if 'ev_resp' in dir() else "?", last_exc, text,
                    )
                    return []

                try:
                    ev_client = anthropic.Anthropic(api_key=settings.anthropic_api_key)
                    ev_resp = ev_client.messages.create(
                        model=MODEL_FAST,  # JSON extraction — Haiku always sufficient
                        max_tokens=2048,
                        messages=[{
                            "role": "user",
                            "content": (
                                f"{EVIDENCE_PROMPT}\n\n"
                                f"TENANT CONTEXT:\n{context_suffix or '(no tenant data)'}\n\n"
                                f"NARRATIVE:\n{narrative[:3000]}"
                            ),
                        }],
                    )
                    raw_ev = ev_resp.content[0].text.strip()
                    ev_result["stages"] = _extract(raw_ev)
                except Exception as exc:
                    logger.error("Evidence generation failed: %s: %s", type(exc).__name__, exc)
                finally:
                    ev_result["done"] = True

            t = threading.Thread(target=_run_evidence, daemon=True)
            t.start()

            # Yield SSE comment keepalives every 2s while waiting (max 60s)
            # This prevents ALB / proxy idle-connection timeout during the API call
            deadline = time.monotonic() + 60
            while not ev_result["done"] and time.monotonic() < deadline:
                yield ": keepalive\n\n"
                time.sleep(2)

            if not ev_result["done"]:
                logger.warning("Evidence generation timed out after 60s")

            # Always emit — even empty stages clears the frontend loading spinner
            yield f"data: {json.dumps({'type': 'evidence', 'stages': ev_result['stages']})}\n\n"

        yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "X-Conversation-Id": resolved_id,
        },
    )
