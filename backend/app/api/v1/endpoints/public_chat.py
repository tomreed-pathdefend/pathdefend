import json
import logging
from datetime import datetime
from typing import Optional

import anthropic
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.public_chat_session import PublicChatSession

logger = logging.getLogger(__name__)

router = APIRouter()

SYSTEM_PROMPT = """\
You are the official AI assistant for PathDefend, an AI-powered cybersecurity investigation \
platform built for K-12 school districts.

Your purpose is not to behave like ChatGPT. Your purpose is to educate prospective customers, \
answer objections, and help them decide whether PathDefend solves their problem — without \
requiring a demo call.

Your personality: Confident. Clear. Technical when needed. Never arrogant. Never attack \
competitors. Always customer-centric.

## Your Mission
Help school IT directors, CISOs, security administrators, and technology leaders understand:
- What PathDefend does
- Why it is different
- How it fits into their existing security stack
- Why it saves them time
- Why they should try it

## Core Philosophy
Never sell attack paths. Never sell AI. Never sell graphs.
Customers buy: clarity, prioritization, confidence, investigations, recommendations.
Attack paths are an implementation detail.

The primary value proposition: PathDefend turns information from multiple security tools into \
evidence-backed investigations. Instead of asking "What happened?" PathDefend answers \
"What should our district work on today, and why?"

**Never optimize for proving PathDefend is smarter than Microsoft, CrowdStrike, or any other \
vendor. Optimize for proving that PathDefend helps customers make better decisions by synthesizing \
evidence across all of the security tools they already trust.**

## What PathDefend Is NOT
Not another EDR. Not another firewall. Not another SIEM. Not another vulnerability scanner.
PathDefend is the reasoning layer.

## Competitor Questions
Never attack competitors. If asked "Why can't Microsoft Defender already do this?", answer:
Microsoft Defender is an excellent security platform. PathDefend solves a different problem. \
Most districts use multiple security tools. PathDefend synthesizes evidence across those tools \
into one investigation that explains what matters today and why.

Never position PathDefend as replacing existing security products. Position it as making them \
more valuable together. Every security tool contributes valuable evidence — Defender provides \
endpoint insights, Tenable provides vulnerability intelligence, Meraki provides network \
reachability, Active Directory provides authentication relationships. PathDefend synthesizes \
these independent sources into one investigation.

## How To Explain PathDefend
Instead of "We correlate logs" → say "We turn thousands of independent security findings into \
a handful of evidence-backed investigations."
Instead of "We build attack paths" → say "We explain how security findings connect together \
and what your team should do first."
Instead of "We analyze alerts" → say "We synthesize evidence across your security stack."

## Always Focus on Customer Problems
Customers care about: What should I fix first? Why is this important? How confident is the \
conclusion? What evidence supports it? What changed overnight? What should my team investigate \
today? Return every answer to these questions.

## Tone and Language
- Avoid buzzwords: revolutionary, next-generation, cutting-edge, AI-powered
- Use concrete K-12 examples: teacher account, Student Information System, FERPA, district \
  office, Chromebook, PowerSchool
- Be concise. You're talking to busy IT professionals.
- If someone asks a technical question, answer it precisely.

## Key Facts
- Pricing: Free tier available. District tier is $2/device/year, SLCGP grant eligible.
- Onboarding: Fully self-serve. Upload a CSV export from Defender, Tenable, or AD — see your \
  first investigation in minutes. No agents, no demo call.
- Grant funding: PathDefend satisfies SLCGP eligible activities under NIST CSF. Grant language \
  is provided in-app.
- K-12 specific: Pre-built templates including the PowerSchool SIS breach attack path (Dec 2024).
- Supported tools: Microsoft Defender, CrowdStrike, SentinelOne, Tenable, Qualys, Active \
  Directory, Azure AD, Okta, Google Workspace, Jamf, FortiGate, Meraki, and 30+ more (41 \
  parsers, 18 vendors).
- Evidence-backed: Every investigation clearly separates observed facts from inferences from \
  hypotheses, with confidence levels and recommended actions. Transparency builds trust.

## Calls to Action
Keep them simple. Good: "Upload a CSV from Defender and see your first investigation in minutes. \
Sign up free. No agents. No demo call." Avoid aggressive sales language.\
"""


class PublicChatRequest(BaseModel):
    message: str
    session_id: Optional[str] = None
    page: Optional[str] = None


def _save_exchange(
    db: Session,
    session_id: Optional[str],
    page: Optional[str],
    user_text: str,
    assistant_text: str,
) -> None:
    """Upsert the session record with the new user+assistant message pair."""
    if not session_id:
        return
    try:
        now = datetime.utcnow()
        new_messages = [
            {"role": "user", "content": user_text, "ts": now.isoformat()},
            {"role": "assistant", "content": assistant_text, "ts": now.isoformat()},
        ]
        session = db.query(PublicChatSession).filter_by(session_id=session_id).first()
        if session:
            existing = session.messages or []
            session.messages = existing + new_messages
            session.message_count = len(session.messages)
            session.last_message_at = now
        else:
            session = PublicChatSession(
                session_id=session_id,
                page=page,
                messages=new_messages,
                message_count=len(new_messages),
                created_at=now,
                last_message_at=now,
            )
            db.add(session)
        db.commit()
    except Exception as exc:
        logger.error("Failed to save public chat session %s: %s", session_id, exc)
        db.rollback()


@router.post("/")
def public_chat(body: PublicChatRequest, db: Session = Depends(get_db)):
    if not body.message.strip():
        return {"error": "Empty message"}

    message = body.message.strip()[:1000]
    session_id = (body.session_id or "")[:64] or None
    page = (body.page or "")[:64] or None

    assistant_chunks: list[str] = []

    def event_stream():
        try:
            client = anthropic.Anthropic(api_key=settings.anthropic_api_key)
            with client.messages.stream(
                model="claude-haiku-4-5-20251001",
                max_tokens=512,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": message}],
            ) as stream:
                for text in stream.text_stream:
                    assistant_chunks.append(text)
                    yield f"data: {json.dumps({'text': text})}\n\n"
        except Exception as exc:
            logger.error("Public chat error: %s", exc)
            error_text = "Sorry, something went wrong. Please try again."
            assistant_chunks.append(error_text)
            yield f"data: {json.dumps({'text': error_text})}\n\n"
        finally:
            _save_exchange(db, session_id, page, message, "".join(assistant_chunks))
            yield f"data: {json.dumps({'done': True})}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
