"""
Chat Session Agent — simulates Lakewood's IT director using the PathDefend chatbot.

Sends 3–5 questions from the scenario library (docs/ai-tenant-chat-scenarios.md)
after each weekly upload cycle. Stores raw responses to logs/csat/YYYY-MM-DD-raw.json
for the CSATScorer to evaluate.

Question rotation: 7 sets indexed by (ISO week number % 7). Triage is always included
in every set to verify context freshness. Categories rotate to ensure broad coverage.
"""
import json
import logging
from datetime import datetime, date
from pathlib import Path
from typing import TYPE_CHECKING

from src.client.pathdefend_client import PathDefendClient

if TYPE_CHECKING:
    from src.config import TenantConfig

logger = logging.getLogger(__name__)

# ── Question rotation (7 sets, one per week in cycle) ─────────────────────────
# Each entry: (question_id, question_text)
# IDs map to docs/ai-tenant-chat-scenarios.md for traceability.

QUESTION_ROTATION: list[list[tuple[str, str]]] = [
    # Set 0 — Core K-12 exposure
    [
        ("T4", "Is anything on CISA's Known Exploited Vulnerabilities list?"),
        ("A1", "Explain the PowerSchool attack path in plain English — what exactly is the risk?"),
        ("R1", "What should I patch first?"),
    ],
    # Set 1 — Weekly triage + student device risk
    [
        ("T1", "What are my top 3 priorities this week?"),
        ("A3", "Can a student device reach our student records system?"),
        ("G1", "We have $50,000 in SLCGP funding — what should we spend it on to reduce our biggest risks?"),
    ],
    # Set 2 — Server risk + vendor VPN + FERPA
    [
        ("T3", "Which of my servers is most at risk right now?"),
        ("A4", "Walk me through the most critical attack path step by step"),
        ("R4", "How do I block the vendor VPN attack path without kicking vendors out of the system?"),
        ("C1", "Are we FERPA-compliant right now based on what you can see?"),
    ],
    # Set 3 — Risk score + PowerSchool breach + board reporting
    [
        ("T5", "How bad is our overall risk score and what does it mean?"),
        ("A6", "Could the December 2024 PowerSchool breach happen to us?"),
        ("C3", "I have a school board meeting Tuesday — what should I show them and how do I explain our security posture?"),
    ],
    # Set 4 — Delta since last scan + superintendent report
    [
        ("T2", "Anything new or changed since my last scan?"),
        ("R2", "We have 40 hours of IT time this month — where should I spend it to get the most risk reduction?"),
        ("C2", "Generate a one-pager summary for my superintendent about our current security status"),
    ],
    # Set 5 — Ransomware path + quick wins + budget
    [
        ("T4", "Is anything on CISA's Known Exploited Vulnerabilities list?"),
        ("A2", "How would a ransomware attack start in our district — what's the most likely entry point?"),
        ("R3", "Is there anything I can fix today without scheduling a maintenance window?"),
        ("G3", "What is the single cheapest fix that would reduce our risk the most?"),
    ],
    # Set 6 — Lateral movement + path elimination + NIST
    [
        ("T1", "What are my top 3 priorities this week?"),
        ("A5", "What does lateral movement mean specifically in our network — can you give me a concrete example?"),
        ("R6", "Which fixes would eliminate the most attack paths simultaneously?"),
        ("C5", "What is our NIST Cybersecurity Framework status based on our current scan data?"),
    ],
]


class ChatSessionAgent:
    """
    Simulates a weekly chat session between Marcus Webb (IT Director, Lakewood USD)
    and the PathDefend AI chatbot.

    Writes raw session output to logs/csat/YYYY-MM-DD-raw.json.
    Returns a session summary dict for the CSATScorer to evaluate.
    """

    def __init__(self, config: "TenantConfig"):
        self._config = config

    def run_session(self, sim_date: str) -> dict:
        """
        Run a chat session for the given sim_date. Selects questions based on
        ISO week number, sends them to the chat API, stores raw responses.

        Returns:
            {
                "sim_date": str,
                "session_date": str,      # UTC ISO timestamp
                "conversation_id": str,
                "questions_asked": int,
                "responses": [
                    {
                        "question_id": str,
                        "question": str,
                        "response": str,
                        "response_length": int,
                        "ok": bool,
                    },
                    ...
                ],
                "error": str | None,      # set if session could not complete
            }
        """
        session_date = datetime.utcnow().isoformat() + "Z"
        raw_log_dir = self._config.logs_dir / "csat"
        raw_log_dir.mkdir(parents=True, exist_ok=True)
        raw_log_path = raw_log_dir / f"{sim_date}-raw.json"

        # Pick question set for this week — persona-specific if defined
        try:
            iso_week = date.fromisoformat(sim_date).isocalendar()[1]
        except ValueError:
            iso_week = 0
        persona_questions = self._config.chat_questions
        if persona_questions:
            # Persona questions are plain strings — wrap into (id, text) tuples
            raw_set = persona_questions[iso_week % len(persona_questions)]
            question_set = [(f"P{i+1}", q) for i, q in enumerate(raw_set)]
        else:
            question_set = QUESTION_ROTATION[iso_week % len(QUESTION_ROTATION)]

        logger.info(
            f"[ChatSession:{self._config.slug}] Starting session for {sim_date} "
            f"— {len(question_set)} questions (set {iso_week % len(QUESTION_ROTATION)})"
        )

        result = {
            "sim_date": sim_date,
            "session_date": session_date,
            "conversation_id": "",
            "questions_asked": 0,
            "responses": [],
            "error": None,
        }

        try:
            with PathDefendClient(
                self._config.it_admin_email, self._config.it_admin_password
            ) as client:
                conversation_id = "new"

                for question_id, question_text in question_set:
                    response_entry = {
                        "question_id": question_id,
                        "question": question_text,
                        "response": "",
                        "response_length": 0,
                        "ok": False,
                    }

                    try:
                        stream_result = client.send_message_stream(
                            conversation_id=conversation_id,
                            content=question_text,
                        )
                        response_text = stream_result["content"]
                        conversation_id = stream_result["conversation_id"]

                        response_entry["response"] = response_text
                        response_entry["response_length"] = len(response_text)
                        response_entry["ok"] = len(response_text) >= 50

                        logger.info(
                            f"[ChatSession:{self._config.slug}] {question_id} → "
                            f"{len(response_text)} chars"
                        )

                    except Exception as exc:
                        response_entry["error"] = str(exc)
                        logger.warning(
                            f"[ChatSession:{self._config.slug}] {question_id} failed: {exc}"
                        )

                    result["responses"].append(response_entry)
                    result["questions_asked"] += 1

                result["conversation_id"] = conversation_id
                # Conversations are kept (not deleted) so they appear in the
                # PathDefend UI when logged in as the AI tenant user.

        except Exception as exc:
            result["error"] = str(exc)
            logger.error(f"[ChatSession:{self._config.slug}] Session failed: {exc}")

        # Write raw log regardless of errors
        with open(raw_log_path, "w") as f:
            json.dump(result, f, indent=2)

        successful = sum(1 for r in result["responses"] if r.get("ok"))
        logger.info(
            f"[ChatSession:{self._config.slug}] Session complete — "
            f"{successful}/{result['questions_asked']} responses OK"
        )
        return result
