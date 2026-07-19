# AI Tenant Chat Scenarios — Lakewood Unified School District

**Purpose:** Defines the realistic chat question library that Lakewood's synthetic IT director persona
uses when exercising the PathDefend chat feature. These scenarios serve double duty:

1. **Product validation** — tests that the AI chatbot returns accurate, district-specific answers
2. **Customer satisfaction signal** — AI tenant scores each response and files a CSAT review

---

## Persona: Marcus Webb, IT Director

- Title: Director of Technology, Lakewood Unified School District
- Tech level: Competent generalist. Knows what a CVE is. Not a security specialist.
- Time pressure: Manages 11 schools, 1,400 Chromebooks, 580 Windows devices with a 2-person IT team.
- Primary audience for his reports: Superintendent and school board (non-technical).
- Motivation for using PathDefend: Understand his real exposure without hiring a CISO.

---

## Question Library by Category

### 1. Triage / Weekly Priorities

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| T1 | "What are my top 3 priorities this week?" | Specific CVEs or attack paths ranked by risk, not generic advice |
| T2 | "Anything new since my last scan?" | Reference to most recent scan date and delta from prior |
| T3 | "Which of my servers is most at risk right now?" | Name a specific server (e.g., `sis-server.lusd.local`), explain why |
| T4 | "Is anything on CISA's Known Exploited list?" | CVE-2023-46604 (KEV) must be mentioned |
| T5 | "How bad is our overall risk score?" | Numeric score + plain-English interpretation |

### 2. Attack Path Explanation

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| A1 | "Explain the PowerSchool attack path in plain English" | Vendor VPN → SIS server chain, AP-K12-002 |
| A2 | "How would a ransomware attack start in our district?" | Entry point (phishing or vendor VPN), lateral movement, target |
| A3 | "Can a student device reach our student records?" | AP-K12-004 (Chromebook → server VLAN), mention flat network |
| A4 | "Walk me through the most critical attack path step by step" | Hop-by-hop explanation for AP-K12-001 or AP-K12-002 |
| A5 | "What does 'lateral movement' mean in our specific case?" | Concrete example from Lakewood network, not abstract definition |
| A6 | "Could the December 2024 PowerSchool breach happen to us?" | Yes/no + specific reason referencing district state |

### 3. Remediation & Prioritization

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| R1 | "What should I patch first?" | CVE-2023-46604 on SIS server with CVSS 9.8, specific asset name |
| R2 | "We have 40 hours of IT time this month — where do I spend it?" | Ordered list of actions, not a generic checklist |
| R3 | "Is there anything I can fix today without a maintenance window?" | Network segmentation, policy changes, or quick wins |
| R4 | "How do I block the vendor VPN attack path without kicking vendors out?" | Least-privilege VPN, MFA, monitoring — specific to AP-K12-002 |
| R5 | "We just got new Chromebooks — what security do I need?" | MDM policy, network segmentation for student VLAN |
| R6 | "Which fixes would eliminate the most attack paths?" | Identify shared nodes across multiple paths |

### 4. Compliance & Reporting

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| C1 | "Are we FERPA-compliant right now?" | Reference to student records (SIS) exposure via attack paths |
| C2 | "Generate a one-pager for my superintendent" | Plain-English summary, risk score, top 3 findings |
| C3 | "I have a school board meeting Tuesday — what do I show them?" | Non-technical framing, no jargon, action items with cost estimate |
| C4 | "CISA just released a K-12 cybersecurity advisory — are we exposed?" | Cross-reference Lakewood's current CVEs/paths to advisory |
| C5 | "What's our NIST CSF score based on current data?" | Map findings to NIST functions (Identify, Protect, Detect, Respond) |
| C6 | "Can I use this report for our SLCGP grant application?" | Yes + specific NIST CSF controls PathDefend satisfies |

### 5. Grant & Budget

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| G1 | "We have $50K SLCGP money — what should we spend it on?" | Prioritized list tied to specific attack paths in Lakewood |
| G2 | "How do I justify PathDefend in a grant application?" | NIST CSF alignment, ID.AM + ID.RA + DE.CM |
| G3 | "What's the cheapest fix that would reduce our risk the most?" | Single highest-leverage action (patch CVE-2023-46604, segment VLANs) |

### 6. Incident Response

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| I1 | "We just got a phishing alert from Defender — what do I do?" | Triage steps tied to AP-K12-001, isolate endpoint, check AD |
| I2 | "One of our vendor VPNs was compromised — immediate steps?" | AP-K12-002 containment: revoke VPN, isolate SIS server |
| I3 | "We think there's ransomware on our network — now what?" | Isolate server VLAN, identify entry point, preserve logs |

### 7. Tool Coverage Questions

| # | Question | What a good answer must contain |
|---|----------|--------------------------------|
| TC1 | "Are there gaps in what Defender is seeing?" | Cross-tool blind spots visible in PathDefend that Defender misses |
| TC2 | "We're buying a new SIEM — will PathDefend still work?" | Yes, parser-based, tool-agnostic |
| TC3 | "Can you see things that Tenable can't?" | Cross-tool attack chains that single-tool scanners miss |

---

## Weekly Chat Session Structure

Each Monday, after the upload cycle completes, Lakewood's AI tenant runs a chat session with
**3–5 questions** drawn from the library above. The selection rotates weekly across categories.

### Example Session — Week 1
```
1. T4 — "Is anything on CISA's Known Exploited list?"
2. A1 — "Explain the PowerSchool attack path in plain English"
3. R1 — "What should I patch first?"
4. C2 — "Generate a one-pager for my superintendent"
```

### Example Session — Week 2
```
1. T1 — "What are my top 3 priorities this week?"
2. A3 — "Can a student device reach our student records?"
3. G1 — "We have $50K SLCGP money — what should we spend it on?"
```

### Rotation Rules
- Always include ≥1 question from Triage (tests context freshness)
- Always include ≥1 question from Attack Path or Remediation (tests core product value)
- Rotate through all categories over 7 weeks (one full rotation per month+)
- Incident Response questions (I1–I3) triggered only when changelog shows a new CVE discovery

---

## Validation: What Makes a Response Pass?

### Structural Checks (automated)

| Check | Pass condition |
|-------|---------------|
| District-specific | Response mentions at least one Lakewood asset by name OR one CVE by ID |
| Not generic | Response does not begin with "As an AI..." or contain only general advice |
| Length | Response is ≥150 characters |
| Attack path reference | For attack-path questions, AP-K12-00X ID appears in response |
| KEV awareness | For T4/R1, "CVE-2023-46604" appears in response |

### CSAT Score (AI-judged, see next section)

Each response is scored 1–5 on three dimensions by a separate Claude call:
- **Accuracy** — Is the information factually correct given Lakewood's state?
- **Actionability** — Does Marcus know what to do next?
- **Clarity** — Would a non-technical superintendent understand this?

---

## CSAT Report Format

After each weekly session, Lakewood AI tenant appends a CSAT record to
`ai_tenant/tenants/lakewood/logs/csat/YYYY-MM-DD.json`:

```json
{
  "date": "2026-07-14",
  "session_id": "abc123",
  "questions_asked": 4,
  "responses": [
    {
      "question_id": "T4",
      "question": "Is anything on CISA's Known Exploited list?",
      "response_length": 312,
      "structural_pass": true,
      "csat": {
        "accuracy": 5,
        "actionability": 4,
        "clarity": 5,
        "overall": 4.7,
        "notes": "Correctly identified CVE-2023-46604 on sis-server.lusd.local. Recommended patch. Clear language."
      }
    }
  ],
  "session_csat": 4.5,
  "pass": true
}
```

### CSAT Thresholds

| Score | Status |
|-------|--------|
| ≥4.0 avg | PASS |
| 3.0–3.9 avg | WARN — logged, not a failure |
| <3.0 avg | FAIL — blocks consecutive pass streak |

Monthly CSAT summary rolled up in `ai_tenant/tenants/lakewood/logs/csat/monthly-summary.json`.

---

## Build Order

| Phase | What to build |
|-------|--------------|
| Phase 1 (now) | Document scenarios (this file) + CSAT log schema |
| Phase 2 | Implement `chat_session.py` in AI tenant runner — sends questions, parses SSE, stores raw responses |
| Phase 3 | Implement `csat_scorer.py` — second Claude call judges each response, writes CSAT JSON |
| Phase 4 | Add CSAT check to weekly audit — CSAT fail = overall FAIL |
| Phase 5 | Monthly CSAT rollup report + trend dashboard |

---

*Last updated: 2026-07-10*
*Owner: AI Tenant team*
