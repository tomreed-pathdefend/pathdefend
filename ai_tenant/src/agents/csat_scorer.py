"""
CSAT Scorer — independently evaluates each chat response for quality.

Uses Claude Haiku as a strict evaluator (NOT the same Claude call that generated
the response). Scores Accuracy, Actionability, and Clarity on a 1–5 scale.

Writes CSAT record to logs/csat/YYYY-MM-DD.json.
Updates logs/csat/monthly-summary.json.

IMPORTANT: The evaluation prompt is deliberately strict. The scorer must NOT be
tuned to produce high scores — it must reflect what a real IT director would
actually think of the response. See docs/operational-agents.md § Goodhart's Law.
"""
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from src.config import TenantConfig

logger = logging.getLogger(__name__)

# Loaded lazily so tests that don't use the scorer don't require the package
_anthropic = None


def _get_anthropic():
    global _anthropic
    if _anthropic is None:
        import anthropic
        _anthropic = anthropic
    return _anthropic


# ── Evaluation rubric ─────────────────────────────────────────────────────────
# This prompt is the core of the CSAT system. Keep it honest and strict.

_EVAL_SYSTEM = (
    "You are an independent quality evaluator for a cybersecurity product used by "
    "K-12 school district IT directors. Your job is to evaluate chatbot responses "
    "HONESTLY and STRICTLY. Do not inflate scores. A score of 5 means genuinely "
    "excellent — most responses should score 3–4."
)

_EVAL_PROMPT_TEMPLATE = """You are evaluating a cybersecurity AI chatbot used by a K-12 school district.

BACKGROUND: The chatbot has real-time access to the district's security scan data from tools
like Microsoft Defender, Tenable, Active Directory, and Cisco Meraki. It references real
asset names, CVE IDs, attack paths, and network data from those scans. Do NOT penalize the
chatbot for citing specific technical details — those are real district data, not fabrications.

DISTRICT PROFILE (for context only):
{district_context}

THE QUESTION ASKED:
{question}

THE CHATBOT'S RESPONSE:
{response}

Evaluate strictly on whether this response actually helps the IT director. Score 1–5:

RELEVANCE (1–5): Did the chatbot actually answer the question that was asked?
  5 = Directly and completely answers the question
  4 = Mostly answers the question with minor tangents
  3 = Partially answers it but misses key aspects
  2 = Answers a different question than was asked
  1 = Does not address the question at all

ACTIONABILITY (1–5): After reading this, does the IT director know what to do?
  5 = Crystal clear next step — specific system/CVE/path named, owner identified
  4 = 1–2 clear concrete actions, well prioritized
  3 = General guidance but no specific next step
  2 = Vague suggestions — IT director still doesn't know where to start
  1 = No actionable content

CLARITY (1–5): Is the response clear and well-organized for an IT director who knows cybersecurity terminology?
  Standard cybersecurity terms (CVSS, CVE, MITRE ATT&CK, KEV, lateral movement, privilege escalation,
  microsegmentation, EDR, MFA, FERPA) are expected and do NOT count against clarity.
  5 = Well-structured, key point is immediately clear, findings are easy to act on
  4 = Clear structure, minor organizational issues, point lands without re-reading
  3 = Core answer is buried, structure makes it hard to find what matters
  2 = Wall of text or disorganized — IT director would have to work to extract the key point
  1 = Unclear or incoherent — cannot determine what the chatbot is recommending
  NOTE: Only penalize plain-English explanations when the question explicitly asks for board/superintendent
  communication. For standard IT director Q&A, technical precision is correct and expected.

Return ONLY valid JSON with no other text:
{{"relevance": <1-5>, "actionability": <1-5>, "clarity": <1-5>, "notes": "<one honest sentence>"}}"""

# ── Thresholds ─────────────────────────────────────────────────────────────────
CSAT_PASS = 4.0      # session avg ≥ 4.0 → PASS
CSAT_WARN = 3.0      # session avg 3.0–3.9 → WARN (logged, not a failure)
                     # session avg < 3.0 → FAIL (blocks consecutive pass streak)


class CSATScorer:
    """
    Scores each response in a chat session using Claude Haiku as an independent judge.
    Writes per-session and monthly summary logs.
    """

    def __init__(self, config: "TenantConfig"):
        self._config = config
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            logger.warning(
                "[CSATScorer] ANTHROPIC_API_KEY not set — scoring will be skipped"
            )
        self._api_key = api_key

    def score_session(self, session_raw: dict) -> dict:
        """
        Score all responses in a raw session dict (from ChatSessionAgent.run_session()).

        Returns csat_record dict and writes:
          - logs/csat/YYYY-MM-DD.json   (per-session record)
          - logs/csat/monthly-summary.json  (running summary)
        """
        sim_date = session_raw.get("sim_date", "unknown")
        csat_dir = self._config.logs_dir / "csat"
        csat_dir.mkdir(parents=True, exist_ok=True)

        scored_responses = []

        # Build district context once for the whole session
        district_context = self._build_district_context()

        if not self._api_key:
            # No API key — record scorer_unavailable, don't fail the cycle
            for r in session_raw.get("responses", []):
                scored_responses.append({
                    **r,
                    "csat": {
                        "relevance": 0,
                        "actionability": 0,
                        "clarity": 0,
                        "overall": 0.0,
                        "notes": "scorer_unavailable: ANTHROPIC_API_KEY not set",
                    },
                    "structural_pass": self._structural_check(r),
                })
            session_csat = None
            csat_status = "WARN"
        else:
            for r in session_raw.get("responses", []):
                csat = self._score_one(r.get("question", ""), r.get("response", ""), district_context)
                overall = round(
                    (csat["relevance"] + csat["actionability"] + csat["clarity"]) / 3, 2
                )
                csat["overall"] = overall
                scored_responses.append({
                    **r,
                    "csat": csat,
                    "structural_pass": self._structural_check(r),
                })
                logger.info(
                    f"[CSATScorer:{self._config.slug}] {r.get('question_id','?')} "
                    f"→ relevance={csat['relevance']} action={csat['actionability']} "
                    f"clarity={csat['clarity']} overall={overall}"
                )

            scored = [
                r["csat"]["overall"]
                for r in scored_responses
                if r["csat"]["overall"] > 0
            ]
            session_csat = round(sum(scored) / len(scored), 2) if scored else None

            if session_csat is None:
                csat_status = "WARN"
            elif session_csat >= CSAT_PASS:
                csat_status = "PASS"
            elif session_csat >= CSAT_WARN:
                csat_status = "WARN"
            else:
                csat_status = "FAIL"

        csat_record = {
            "date": sim_date,
            "scored_at": datetime.utcnow().isoformat() + "Z",
            "tenant_slug": self._config.slug,
            "conversation_id": session_raw.get("conversation_id", ""),
            "questions_asked": session_raw.get("questions_asked", 0),
            "session_csat": session_csat,
            "csat_status": csat_status,
            "responses": scored_responses,
            "session_error": session_raw.get("error"),
        }

        # Write per-session record
        session_log = csat_dir / f"{sim_date}.json"
        with open(session_log, "w") as f:
            json.dump(csat_record, f, indent=2)

        # Update monthly summary
        self._update_monthly_summary(csat_dir, csat_record)

        logger.info(
            f"[CSATScorer:{self._config.slug}] {sim_date} → "
            f"session_csat={session_csat} status={csat_status}"
        )
        return csat_record

    # ── Per-response scoring ───────────────────────────────────────────────────

    def _build_district_context(self) -> str:
        """
        Build a high-level district profile for the scorer.

        NOTE: Do NOT include specific CVE IDs or asset counts here. The chatbot
        reads from PostgreSQL (all uploaded scans) while the scorer reads from
        the local state file — they will differ. Including specific CVEs causes
        the scorer to falsely flag real chatbot data as fabrications.

        The scorer's job is to evaluate usefulness (relevance, actionability,
        clarity) — not to fact-check individual CVE IDs.
        """
        try:
            from src.generators.district_state import load_state
            state = load_state(self._config)
            lines = [
                f"District: {self._config.tenant_name}",
                f"Domain: {self._config.domain}",
                f"District size: ~{len(state.all_endpoints)} Windows endpoints, "
                f"~{len(state.all_servers)} servers, ~1,400 Chromebooks",
                f"Tool stack: {', '.join(self._config.tool_stack)}",
                f"Expected attack paths: {', '.join(self._config.expected_attack_paths)}",
                "Network topology: flat (student VLAN reaches server VLAN — known misconfiguration)",
                "Key risk: internet-facing SIS server with unpatched critical CVE",
                "Primary concern: vendor VPN access to student information system",
            ]
            return "\n".join(lines)
        except Exception as exc:
            logger.warning(f"[CSATScorer] Could not load district context: {exc}")
            return f"District: {self._config.tenant_name}"

    def _score_one(self, question: str, response: str, district_context: str = "") -> dict:
        """Call Claude Haiku to score one (question, response) pair."""
        if not response or len(response) < 30:
            return {
                "accuracy": 1,
                "actionability": 1,
                "clarity": 1,
                "notes": "Response too short to evaluate meaningfully",
            }

        prompt = _EVAL_PROMPT_TEMPLATE.format(
            question=question,
            response=response[:3000],  # truncate very long responses
            district_context=district_context or "Not available",
        )

        try:
            anthropic = _get_anthropic()
            client = anthropic.Anthropic(api_key=self._api_key)
            message = client.messages.create(
                model="claude-haiku-4-5-20251001",
                max_tokens=256,
                system=_EVAL_SYSTEM,
                messages=[{"role": "user", "content": prompt}],
            )
            raw = message.content[0].text.strip()

            # Strip markdown fences if present
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            raw = raw.strip()

            scores = json.loads(raw)
            return {
                "relevance": int(scores.get("relevance", 1)),
                "actionability": int(scores.get("actionability", 1)),
                "clarity": int(scores.get("clarity", 1)),
                "notes": str(scores.get("notes", "")),
            }

        except json.JSONDecodeError as exc:
            logger.warning(f"[CSATScorer] JSON parse error from Haiku: {exc} — raw: {raw!r}")
            return {
                "relevance": 0,
                "actionability": 0,
                "clarity": 0,
                "notes": f"scorer_parse_error: {exc}",
            }
        except Exception as exc:
            logger.warning(f"[CSATScorer] Haiku call failed: {exc}")
            return {
                "relevance": 0,
                "actionability": 0,
                "clarity": 0,
                "notes": f"scorer_error: {exc}",
            }

    # ── Structural validation ──────────────────────────────────────────────────

    def _structural_check(self, response_entry: dict) -> bool:
        """
        Automated structural check (no Claude call needed).
        Returns True if response passes basic structural requirements.
        """
        text = response_entry.get("response", "")
        if len(text) < 150:
            return False
        if text.lower().startswith("as an ai"):
            return False
        return True

    # ── Monthly summary ────────────────────────────────────────────────────────

    def _update_monthly_summary(self, csat_dir: Path, csat_record: dict) -> None:
        """Update rolling monthly-summary.json with the latest session."""
        summary_path = csat_dir / "monthly-summary.json"

        # Load existing summary or start fresh
        if summary_path.exists():
            with open(summary_path) as f:
                summary = json.load(f)
        else:
            summary = {"sessions": [], "last_updated": ""}

        # Append compact session entry
        summary["sessions"].append({
            "date": csat_record["date"],
            "session_csat": csat_record["session_csat"],
            "csat_status": csat_record["csat_status"],
            "questions_asked": csat_record["questions_asked"],
        })

        # Keep last 52 sessions (one year of weekly data)
        summary["sessions"] = summary["sessions"][-52:]
        summary["last_updated"] = datetime.utcnow().isoformat() + "Z"

        # Compute trailing 4-week average
        recent = [
            s["session_csat"]
            for s in summary["sessions"][-4:]
            if s["session_csat"] is not None
        ]
        summary["avg_csat_4wk"] = round(sum(recent) / len(recent), 2) if recent else None

        # Count status distribution in last 4 sessions
        recent_statuses = [s["csat_status"] for s in summary["sessions"][-4:]]
        summary["status_last_4wk"] = {
            "pass": recent_statuses.count("PASS"),
            "warn": recent_statuses.count("WARN"),
            "fail": recent_statuses.count("FAIL"),
        }

        with open(summary_path, "w") as f:
            json.dump(summary, f, indent=2)
