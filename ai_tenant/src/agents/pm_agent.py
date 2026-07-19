"""
AI Product Manager Agent — Component 4 of the Digital District Lab.

Analyzes weekly chat CSAT records, audit results, and CS escalations across
all tenants to identify UX friction, missing documentation, weak chatbot
responses, and product gaps.

Produces:
  - Per-tenant PM report: tenants/{slug}/logs/pm/YYYY-MM-DD.json
  - Cross-tenant digest:  logs/pm-digest/YYYY-MM-DD.json

Uses Claude Sonnet as the analyst. Runs at end of each weekly cycle.

Design principles:
  - Reads from log files, not in-memory state — can run independently.
  - Never blocks the weekly cycle: errors are logged, not raised.
  - Clearly separates facts (log data), analysis (Claude output), and
    recommendations (backlog items with estimated customer impact).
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

_anthropic = None


def _get_anthropic():
    global _anthropic
    if _anthropic is None:
        import anthropic
        _anthropic = anthropic
    return _anthropic


# ── Prompt templates ──────────────────────────────────────────────────────────

_PM_SYSTEM = (
    "You are an AI Product Manager for PathDefend, a cybersecurity attack path "
    "platform built for K-12 school districts. Your job is to analyze weekly "
    "product usage data from simulated school districts and identify the highest-impact "
    "improvements to make to the product.\n\n"
    "You focus on: chatbot response quality, UX friction in the product, missing "
    "documentation, and gaps in features that real school IT directors need.\n\n"
    "Be specific and actionable. Prioritize by estimated customer impact (HIGH/MED/LOW). "
    "Distinguish clearly between facts from the data, your analysis, and your recommendations."
)

_PM_PROMPT_TEMPLATE = """Analyze the following weekly product usage data from {district_name}
({persona_tag}) and identify the top product improvement opportunities.

## District Context
- District: {district_name}
- Persona: {persona_tag}
- Tool stack: {tool_stack}
- Expected attack paths: {expected_paths}

## This Week's Audit Result
- Overall: {audit_result}
- Failing checks: {failing_checks}
- Consecutive passes: {consecutive_passes}

## Chat CSAT Data
- Session CSAT: {session_csat}
- Questions asked: {questions_asked}
- CSAT status: {csat_status}

## Chat Interactions (questions + response summaries)
{chat_interactions}

## CS Escalations (if any)
{cs_escalations}

---

Based on this data, identify 3–5 specific, engineering-ready product improvement opportunities.

For each item, provide:
1. **title**: Short imperative title (e.g. "Add FERPA compliance export to attack path report")
2. **category**: One of: chatbot_quality | documentation | ux_friction | missing_feature | investigation_quality
3. **priority**: HIGH | MED | LOW (based on estimated customer impact)
4. **evidence**: Specific quotes or data points from the session that justify this item
5. **recommendation**: Concrete engineering action (what to build/fix, not just what's wrong)
6. **customer_impact**: One sentence on how this improves the district's experience

Return your response as valid JSON in this exact format:
{{
  "backlog_items": [
    {{
      "title": "...",
      "category": "...",
      "priority": "...",
      "evidence": "...",
      "recommendation": "...",
      "customer_impact": "..."
    }}
  ],
  "summary": "One paragraph synthesis of the key product insights from this district this week."
}}"""

_DIGEST_PROMPT_TEMPLATE = """You are synthesizing product improvement insights across {tenant_count}
simulated K-12 school districts for the week of {week_date}.

## Per-Tenant PM Reports
{tenant_reports}

---

Produce a cross-tenant product digest with:
1. Top 3–5 recurring themes across districts (patterns that appear in multiple tenants)
2. Highest-priority engineering backlog items (consolidated, deduplicated)
3. One-paragraph executive summary for the founder

Return as valid JSON:
{{
  "week_date": "{week_date}",
  "tenants_analyzed": {tenant_count},
  "recurring_themes": [
    {{
      "theme": "...",
      "frequency": "appears in N/M districts",
      "priority": "HIGH | MED | LOW"
    }}
  ],
  "top_backlog_items": [
    {{
      "title": "...",
      "category": "...",
      "priority": "...",
      "source_tenants": ["slug1", "slug2"],
      "recommendation": "..."
    }}
  ],
  "executive_summary": "..."
}}"""


class PMAgent:
    """
    Reads weekly logs from a single tenant and produces a PM report.
    """

    def __init__(self, config: "TenantConfig"):
        self._config = config

    def run_weekly_analysis(self, sim_date: str) -> dict:
        """
        Analyze this week's data for the configured tenant and write a PM report.

        Args:
            sim_date: ISO date string (YYYY-MM-DD) for the current weekly cycle.

        Returns:
            PM report dict (also written to tenants/{slug}/logs/pm/YYYY-MM-DD.json).
        """
        slug = self._config.slug
        logger.info(f"[PMAgent:{slug}] Starting PM analysis for {sim_date}")

        report = {
            "sim_date": sim_date,
            "analyzed_at": datetime.utcnow().isoformat() + "Z",
            "tenant": slug,
            "tenant_name": self._config.tenant_name,
            "persona": self._config.persona or "standard",
            "backlog_items": [],
            "summary": "",
            "error": None,
        }

        try:
            context = self._build_context(sim_date)
            analysis = self._call_claude(context, sim_date)
            report["backlog_items"] = analysis.get("backlog_items", [])
            report["summary"] = analysis.get("summary", "")
            logger.info(
                f"[PMAgent:{slug}] Analysis complete — "
                f"{len(report['backlog_items'])} backlog items"
            )
        except Exception as exc:
            report["error"] = str(exc)
            logger.error(f"[PMAgent:{slug}] Analysis failed: {exc}")

        # Write per-tenant PM log
        pm_dir = self._config.logs_dir / "pm"
        pm_dir.mkdir(parents=True, exist_ok=True)
        with open(pm_dir / f"{sim_date}.json", "w") as f:
            json.dump(report, f, indent=2)

        return report

    # ── Private helpers ───────────────────────────────────────────────────────

    def _build_context(self, sim_date: str) -> dict:
        """Read audit, CSAT, and CS logs for sim_date. Returns structured context dict."""
        context: dict = {
            "audit_result": "UNKNOWN",
            "failing_checks": [],
            "consecutive_passes": 0,
            "session_csat": "n/a",
            "questions_asked": 0,
            "csat_status": "SKIP",
            "chat_interactions": [],
            "cs_escalations": [],
        }

        # Audit log
        audit_log = self._config.logs_dir / "audit_log.jsonl"
        if audit_log.exists():
            last = _read_last_jsonl(audit_log)
            if last:
                context["audit_result"] = last.get("result", "UNKNOWN")
                context["failing_checks"] = last.get("failing_checks", [])
                context["consecutive_passes"] = last.get("consecutive_passes", 0)

        # CSAT record (scored output, not raw)
        csat_file = self._config.logs_dir / "csat" / f"{sim_date}.json"
        if csat_file.exists():
            with open(csat_file) as f:
                csat_data = json.load(f)
            context["session_csat"] = csat_data.get("session_csat", "n/a")
            context["csat_status"] = csat_data.get("csat_status", "SKIP")

        # Chat raw file (questions + responses)
        raw_file = self._config.logs_dir / "csat" / f"{sim_date}-raw.json"
        if raw_file.exists():
            with open(raw_file) as f:
                raw_data = json.load(f)
            context["questions_asked"] = raw_data.get("questions_asked", 0)
            for r in raw_data.get("responses", []):
                # Truncate long responses for the prompt — keep first 400 chars
                response_preview = (r.get("response", "") or "")[:400]
                if len(r.get("response", "")) > 400:
                    response_preview += "..."
                context["chat_interactions"].append({
                    "question": r.get("question", ""),
                    "response_preview": response_preview,
                    "ok": r.get("ok", False),
                })

        # CS escalations
        cs_log = self._config.logs_dir / "cs_log.jsonl"
        if cs_log.exists():
            last_cs = _read_last_jsonl(cs_log)
            if last_cs and last_cs.get("sim_date") == sim_date:
                context["cs_escalations"] = last_cs.get("escalations", [])

        return context

    def _call_claude(self, context: dict, sim_date: str) -> dict:
        """Call Claude Sonnet to analyze context and produce backlog items."""
        anthropic = _get_anthropic()
        client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))

        # Format chat interactions
        chat_text = ""
        for i, interaction in enumerate(context["chat_interactions"], 1):
            ok_marker = "✓" if interaction["ok"] else "✗"
            chat_text += (
                f"Q{i} [{ok_marker}]: {interaction['question']}\n"
                f"Response preview: {interaction['response_preview']}\n\n"
            )
        if not chat_text:
            chat_text = "(No chat data available for this cycle)"

        # Format escalations
        esc_text = ""
        for esc in context["cs_escalations"]:
            esc_text += (
                f"- [{esc.get('severity', '?').upper()}] "
                f"{esc.get('trigger', '?')}: {esc.get('detail', '')}\n"
            )
        if not esc_text:
            esc_text = "(No escalations this week)"

        prompt = _PM_PROMPT_TEMPLATE.format(
            district_name=self._config.tenant_name,
            persona_tag=self._config.persona or "standard",
            tool_stack=", ".join(self._config.tool_stack),
            expected_paths=", ".join(self._config.expected_attack_paths),
            audit_result=context["audit_result"],
            failing_checks=", ".join(context["failing_checks"]) or "none",
            consecutive_passes=context["consecutive_passes"],
            session_csat=context["session_csat"],
            questions_asked=context["questions_asked"],
            csat_status=context["csat_status"],
            chat_interactions=chat_text,
            cs_escalations=esc_text,
        )

        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=2048,
            system=_PM_SYSTEM,
            messages=[{"role": "user", "content": prompt}],
        )

        raw_text = response.content[0].text.strip()

        # Extract JSON from response (handle markdown fences)
        json_text = _extract_json(raw_text)
        return json.loads(json_text)


def run_cross_tenant_digest(
    sim_date: str,
    tenant_reports: list[dict],
    slugs: list[str],
    output_dir: Path,
) -> dict:
    """
    Synthesize PM reports from multiple tenants into a cross-tenant digest.

    Args:
        sim_date: ISO date string for the week.
        tenant_reports: List of per-tenant PM report dicts.
        slugs: Corresponding tenant slugs (same order as tenant_reports).
        output_dir: Directory to write the digest JSON.

    Returns:
        Digest dict (also written to output_dir/YYYY-MM-DD.json).
    """
    digest = {
        "week_date": sim_date,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "tenants_analyzed": len(tenant_reports),
        "recurring_themes": [],
        "top_backlog_items": [],
        "executive_summary": "",
        "error": None,
    }

    if not tenant_reports:
        digest["error"] = "No tenant reports provided"
        return digest

    logger.info(
        f"[PMAgent:digest] Synthesizing {len(tenant_reports)} tenant reports "
        f"for week of {sim_date}"
    )

    try:
        # Format per-tenant summaries for the prompt
        report_text = ""
        for slug, report in zip(slugs, tenant_reports):
            if report.get("error"):
                report_text += f"\n### {slug} ({report.get('persona', '?')})\nERROR: {report['error']}\n"
                continue
            items_text = "\n".join(
                f"  - [{item.get('priority','?')}] {item.get('title','?')}: {item.get('recommendation','')}"
                for item in report.get("backlog_items", [])
            )
            report_text += (
                f"\n### {slug} ({report.get('persona', '?')} — {report.get('tenant_name','?')})\n"
                f"Summary: {report.get('summary','')}\n"
                f"Backlog items:\n{items_text or '(none)'}\n"
            )

        anthropic = _get_anthropic()
        client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))

        prompt = _DIGEST_PROMPT_TEMPLATE.format(
            tenant_count=len(tenant_reports),
            week_date=sim_date,
            tenant_reports=report_text,
        )

        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=2048,
            system=_PM_SYSTEM,
            messages=[{"role": "user", "content": prompt}],
        )

        raw_text = response.content[0].text.strip()
        result = json.loads(_extract_json(raw_text))

        digest["recurring_themes"] = result.get("recurring_themes", [])
        digest["top_backlog_items"] = result.get("top_backlog_items", [])
        digest["executive_summary"] = result.get("executive_summary", "")

        logger.info(
            f"[PMAgent:digest] Digest complete — "
            f"{len(digest['top_backlog_items'])} consolidated items, "
            f"{len(digest['recurring_themes'])} recurring themes"
        )

    except Exception as exc:
        digest["error"] = str(exc)
        logger.error(f"[PMAgent:digest] Digest failed: {exc}")

    # Write digest
    output_dir.mkdir(parents=True, exist_ok=True)
    with open(output_dir / f"{sim_date}.json", "w") as f:
        json.dump(digest, f, indent=2)

    return digest


# ── Utilities ─────────────────────────────────────────────────────────────────

def _read_last_jsonl(path: Path) -> dict | None:
    """Read the last line of a JSONL file. Returns None if empty or unreadable."""
    try:
        with open(path) as f:
            last = None
            for line in f:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line)
                    except json.JSONDecodeError:
                        pass
            return last
    except Exception:
        return None


def _extract_json(text: str) -> str:
    """Extract JSON from a response that may contain markdown code fences."""
    # Strip markdown fences if present
    if "```json" in text:
        start = text.index("```json") + 7
        end = text.index("```", start)
        return text[start:end].strip()
    if "```" in text:
        start = text.index("```") + 3
        end = text.index("```", start)
        return text[start:end].strip()
    # Find first { and last }
    start = text.find("{")
    end = text.rfind("}") + 1
    if start >= 0 and end > start:
        return text[start:end]
    return text
