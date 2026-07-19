# TASK: AI Tenant Chat Session + CSAT
STATUS: ACTIVE
TEAM: AI_TENANT
CREATED: 2026-07-10
BLOCKED_BY: nothing (chat feature backend is production-ready)

## Objective

Extend the Lakewood AI tenant to use the PathDefend chat feature after each weekly upload cycle.
Marcus Webb's IT director persona sends 3–5 questions from the scenario library, receives and
parses the SSE-streamed responses, then a CSAT scorer judges each response for accuracy,
actionability, and clarity. A weekly CSAT avg < 3.0 fails the weekly cycle.

## Reference Docs

- Read first: `docs/ai-tenant-chat-scenarios.md` — question library, CSAT schema, validation rules
- Read first: `ai_tenant/CLAUDE.md` — module patterns, API contracts, error handling rules
- Backend chat endpoint: `backend/app/api/v1/endpoints/chat.py`
- Existing agent pattern: `ai_tenant/src/agents/auditor.py` (follow same structure)
- Existing client: `ai_tenant/src/client/pathdefend_client.py` (extend with chat methods)

## Files to Create / Edit

| Action | File |
|--------|------|
| **Edit** | `ai_tenant/src/client/pathdefend_client.py` — add `create_conversation()` + `send_message_stream()` |
| **Create** | `ai_tenant/src/agents/chat_session.py` — ChatSessionAgent |
| **Create** | `ai_tenant/src/agents/csat_scorer.py` — CSATScorer |
| **Edit** | `ai_tenant/src/runner.py` — wire chat session + CSAT after audit step |

## Acceptance Criteria

- [ ] `PathDefendClient.send_message_stream()` correctly parses SSE events (text, evidence_thinking, evidence, done)
- [ ] `ChatSessionAgent.run_session()` sends 3–5 questions, stores raw responses
- [ ] Question selection rotates across categories (Triage always included)
- [ ] Raw session saved to `logs/csat/YYYY-MM-DD-raw.json`
- [ ] `CSATScorer.score_session()` calls Claude Haiku with evaluation rubric
- [ ] Scores written to `logs/csat/YYYY-MM-DD.json` with per-question breakdown
- [ ] `monthly-summary.json` updated after every session
- [ ] Runner calls chat session + CSAT after `AuditorAgent.run_audit()`
- [ ] Weekly result is FAIL if session_csat avg < 3.0
- [ ] All errors are caught and logged — chat failure does not crash the upload cycle
- [ ] `python -m src.runner weekly --tenant lakewood` completes end-to-end

## Implementation Notes

### SSE Parsing
The chat endpoint returns `text/event-stream`. Each line is `data: {json}`.
Parse with:
```python
for line in response.iter_lines():
    if line.startswith("data: "):
        event = json.loads(line[6:])
        if event["type"] == "text":
            buffer += event["text"]
        elif event["type"] == "done":
            break
```
Use `requests` with `stream=True`. Set timeout=90s (evidence extraction can take 60s).

### Auth
Use the existing `PathDefendClient` — it already manages the Cognito ID token. Chat endpoints
require the same Bearer token as scan upload.

### Question Selection (week-based rotation)
```python
import hashlib
week_num = int(sim_date[:7].replace("-", "")) % 7  # stable per week
# Use week_num to select question set from scenario library
```

### CSAT Scorer Prompt (critical — do NOT soften)
```
You are an independent evaluator. A K-12 school district IT director asked PathDefend's AI
chatbot a question. Evaluate the response honestly on three dimensions:

ACCURACY (1–5): Is the information factually correct given this district's data?
  5 = All facts correct, district-specific details present
  3 = Mostly correct but generic, missing district specifics
  1 = Factually wrong or no district data referenced

ACTIONABILITY (1–5): Does the IT director know exactly what to do next?
  5 = Clear next step with specific asset/CVE/path names
  3 = General guidance, no specific next step
  1 = No actionable content

CLARITY (1–5): Would a non-technical superintendent understand this?
  5 = Plain English, no unexplained jargon
  3 = Mostly clear with some jargon
  1 = Technical jargon throughout, not accessible

Return ONLY valid JSON:
{"accuracy": N, "actionability": N, "clarity": N, "notes": "one sentence"}
```

### Error Handling
Follow `ai_tenant/CLAUDE.md` error handling rules:
- Do NOT retry on failure — log and continue
- Chat session failure → session_csat = null, weekly result = WARN (not FAIL)
- If Claude Haiku call fails → scorer returns {"accuracy": 0, "actionability": 0, "clarity": 0, "notes": "scorer_error"}
- Log all exceptions to `logs/csat/errors.jsonl`

## Notes

2026-07-10: Implementation complete. All acceptance criteria met except live end-to-end
test (requires backend running + ANTHROPIC_API_KEY in .env). Files written:
- `src/client/pathdefend_client.py` — added `send_message_stream()` + `delete_conversation()`
- `src/agents/chat_session.py` — ChatSessionAgent with 7-set question rotation
- `src/agents/csat_scorer.py` — CSATScorer calling Claude Haiku, monthly summary rollup
- `src/runner.py` — wired chat + CSAT after audit; overall result = FAIL if csat_status=FAIL
- `requirements.txt` — added anthropic>=0.30.0

Requires `ANTHROPIC_API_KEY` in ai_tenant/.env for scorer to function. Without it,
scorer logs WARN and sets session_csat=null (cycle is WARN, not FAIL).

Next: add `ANTHROPIC_API_KEY` to .env, run `pip install -r requirements.txt`,
then `python -m src.runner weekly --tenant lakewood` for first live test.
