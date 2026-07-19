# TASK: Customer Success Agent
STATUS: DONE
TEAM: AI_TENANT
CREATED: 2026-07-10
BLOCKED_BY: ACTIVE-ai-tenant-chat-session.md (chat/CSAT must exist for CS Agent to read)

## Objective

Build the Customer Success Agent (Jordan Kim persona) that monitors Lakewood's health
after every weekly cycle and files a formal monthly check-in report. When real customers
arrive, this agent's playbook and log format becomes the real CS Manager's CRM record.

## Reference Docs

- Read first: `docs/operational-agents.md` — CS Agent design, health score formula, escalation triggers
- Read first: `ai_tenant/CLAUDE.md` — module patterns, error handling rules
- Existing pattern: `ai_tenant/src/agents/auditor.py` (follow same class structure)
- CSAT data: `logs/csat/monthly-summary.json` (written by CSATScorer)
- Audit data: `logs/audit_log.jsonl` (written by AuditorAgent, one JSON record per line)

## Files to Create / Edit

| Action | File |
|--------|------|
| **Create** | `ai_tenant/src/agents/cs_agent.py` — CSAgent |
| **Edit** | `ai_tenant/src/runner.py` — wire weekly check + monthly check-in |

## Acceptance Criteria

- [ ] `CSAgent.run_weekly_check()` runs after every weekly cycle
- [ ] Escalation triggers fire correctly (csat < 3.0, audit FAIL, 2 consecutive weeks csat < 3.5)
- [ ] Escalations written to `logs/cs/escalations.jsonl` (append-only)
- [ ] `CSAgent.run_monthly_checkin()` runs on first Monday of each sim month
- [ ] Health score computed from: consecutive passes (40%) + avg CSAT (40%) + pass rate (20%)
- [ ] Monthly report written to `logs/cs/YYYY-MM.json`
- [ ] Status = green (≥85) / amber (65–84) / red (<65)
- [ ] All errors caught and logged — CS Agent failure does not crash the weekly cycle

## Log Format

### `logs/cs/YYYY-MM.json`
```json
{
  "month": "2026-07",
  "tenant": "lakewood",
  "tenant_name": "Lakewood Unified School District",
  "generated_at": "2026-07-07T09:30:00Z",
  "health_score": 91,
  "status": "green",
  "consecutive_passes": 6,
  "avg_csat_4wk": 4.4,
  "pass_rate_4wk": 1.0,
  "highlights": ["..."],
  "concerns": ["..."],
  "action": "No action required — product performing well",
  "escalations_this_month": []
}
```

### `logs/cs/escalations.jsonl`
One JSON record per line, append-only:
```json
{"date": "2026-07-07", "trigger": "csat_below_3", "detail": "session_csat=2.8", "severity": "high"}
```
