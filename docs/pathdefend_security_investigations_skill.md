# PathDefend Security Investigations Skill

**Version:** 1.0  
**Audience:** PathDefend AI, backend, product, and SOC workflow engineers  
**Purpose:** Define how PathDefend should implement billable, evidence-based **Security Investigations**.

---

## 1. Core Concept

PathDefend should not charge customers for raw chat, tokens, or elapsed time.

PathDefend should charge for a completed **Security Investigation**.

A Security Investigation is a structured reasoning workflow that starts from a customer question, alert, ticket, asset, vulnerability, attack path, or daily brief item and ends with a defensible security conclusion.

The product promise is:

> **PathDefend only charges when it can deliver a supported security conclusion with evidence, reasoning, confidence, and recommended actions.**

If PathDefend cannot produce a trusted conclusion because evidence is missing or conflicting, the investigation is rejected or closed as insufficient evidence and should not consume a paid credit.

---

## 2. What Is a Security Investigation?

A Security Investigation is a unit of security reasoning.

It is not:

- one chat message
- one LLM call
- one token quota
- one clock-time session
- one dashboard query

It is closer to a consulting case.

Examples:

- Investigate possible ransomware on `dev-0575`
- Explain why PowerSchool is reachable from a compromised endpoint
- Determine whether `CVE-2024-3400` creates a real attack path
- Compare Recommendation #1 vs Recommendation #2
- Explain why this alert cluster matters
- Determine the blast radius of a compromised identity
- Produce an executive summary for a security incident
- Explain what changed since yesterday and what matters most

---

## 3. Investigation Lifecycle

```text
Ticket / Question / Alert / Path / Asset
        ↓
Intake
        ↓
Scope Classification
        ↓
Evidence Availability Check
        ↓
Accept or Reject
        ↓
Evidence Collection
        ↓
Reasoning Plan
        ↓
Attack Path / Graph Analysis
        ↓
Hypothesis Generation
        ↓
Evidence Validation
        ↓
Recommendation Ranking
        ↓
Narrative / Proof Generation
        ↓
Human Review or Auto-Complete
        ↓
Billable Completion
```

---

## 4. Accepted vs Rejected Investigations

### 4.1 Accepted Investigation

PathDefend should accept an investigation only when it expects it can produce a useful conclusion.

Acceptance requires:

- Relevant tenant data exists
- Required graph entities can be located
- Enough evidence is available
- The question is security-relevant
- The system can define a reasonable investigation scope
- The expected output can be made actionable

Example accepted response:

```text
Accepted.

I can investigate this as a possible ransomware case.

Available evidence:
- Defender alerts
- Asset inventory
- MITRE techniques
- Vulnerability findings
- Attack path graph
- Identity relationships

Expected output:
- Incident narrative
- Supporting evidence
- Attack path impact
- Recommended containment steps
- Confidence level

This will consume 1 Investigation Credit if completed.
```

### 4.2 Rejected Investigation

PathDefend should reject an investigation when it cannot produce a defensible conclusion.

Rejection reasons:

- Missing required data
- Unsupported question type
- Too broad or ambiguous
- No relevant assets found
- No alert/vulnerability/identity/topology evidence available
- Request is outside product scope
- Confidence would be too low

Example rejected response:

```text
Rejected. No charge.

I cannot produce a trusted investigation because firewall reachability and identity data are missing.

I can still provide a limited advisory summary, but it will not be treated as a billable Security Investigation.
```

---

## 5. Billing Rule

An investigation consumes a credit only if PathDefend produces all required completion artifacts.

Minimum billable artifacts:

1. Clear conclusion
2. Evidence chain
3. Reasoning steps
4. Confidence score
5. Actionable recommendation or justified no-action decision
6. Assumptions and limitations

If any of these are missing, the investigation should be marked:

```text
Closed: Insufficient Evidence
Billable: false
```

---

## 6. Data Model

### 6.1 Investigation Table

Suggested table: `security_investigations`

```sql
id UUID PRIMARY KEY
tenant_id UUID NOT NULL
source_type TEXT NOT NULL
source_ref TEXT
title TEXT NOT NULL
status TEXT NOT NULL
billable BOOLEAN DEFAULT FALSE
credit_charged BOOLEAN DEFAULT FALSE
severity TEXT
confidence NUMERIC
created_by TEXT
created_at TIMESTAMP
accepted_at TIMESTAMP
completed_at TIMESTAMP
rejected_at TIMESTAMP
rejection_reason TEXT
summary JSONB
evidence JSONB
reasoning_trace JSONB
recommendations JSONB
assumptions JSONB
limitations JSONB
```

### 6.2 Investigation Status

Allowed statuses:

```text
draft
intake
accepted
rejected
collecting_evidence
reasoning
needs_more_data
completed
closed_insufficient_evidence
cancelled
```

### 6.3 Source Types

```text
manual_question
alert
alert_cluster
asset
vulnerability
identity
attack_path
daily_brief
external_ticket
api
```

---

## 7. Evidence Model

Every investigation must be evidence-backed.

Evidence should be stored as structured objects, not only prose.

Example:

```json
{
  "evidence_id": "ev-001",
  "type": "alert",
  "source": "Microsoft Defender",
  "asset": "dev-0575",
  "technique": "T1486",
  "severity": "high",
  "timestamp": "2026-07-04T10:15:00Z",
  "claim_supported": "Possible ransomware activity",
  "confidence_contribution": 0.25
}
```

Evidence types:

- `asset`
- `alert`
- `vulnerability`
- `identity_relationship`
- `network_edge`
- `firewall_rule`
- `cloud_permission`
- `attack_path`
- `crown_jewel`
- `historical_change`
- `user_input`
- `external_threat_intel`
- `remediation_history`

---

## 8. Reasoning Trace

PathDefend must preserve reasoning as an inspectable chain.

Do not only generate natural language.

Store a structured reasoning trace.

Example:

```json
{
  "claim": "dev-0575 may be involved in ransomware activity",
  "steps": [
    {
      "step": 1,
      "rule": "T1486 indicates encryption activity",
      "evidence": ["ev-001"],
      "conclusion": "Potential ransomware behavior detected"
    },
    {
      "step": 2,
      "rule": "Credential abuse plus PowerShell increases lateral movement risk",
      "evidence": ["ev-002", "ev-003"],
      "conclusion": "Potential intrusion sequence exists"
    },
    {
      "step": 3,
      "rule": "Affected asset participates in path to crown jewel",
      "evidence": ["ev-004"],
      "conclusion": "Business impact is high"
    }
  ],
  "final_conclusion": "Treat as active incident until ruled out"
}
```

---

## 9. Required Output Format

Every completed investigation should produce the following sections.

### 9.1 Executive Conclusion

Short, direct, non-technical where possible.

```text
PathDefend found evidence consistent with an active ransomware-stage incident on dev-0575. The asset participates in a reachable path toward sensitive systems. Immediate isolation is recommended.
```

### 9.2 Recommendation

Specific action.

```text
Isolate dev-0575 from the network and begin forensic triage.
```

### 9.3 Proof

The concise evidence chain.

```text
1. Defender reported T1486 on dev-0575.
2. T1486 indicates data encryption for impact.
3. dev-0575 has reachable paths to internal file services.
4. Credential abuse was also observed on two nearby endpoints.
5. This combination supports treating the case as possible ransomware.
```

### 9.4 Supporting Evidence

List concrete evidence objects.

### 9.5 Assumptions

```text
- Defender alert classification is accurate.
- Asset inventory is current.
- Network topology data is less than 24 hours old.
```

### 9.6 What Would Change This Conclusion?

```text
- If dev-0575 is confirmed to be a test machine.
- If encryption activity is tied to approved backup software.
- If network isolation already occurred before the alert.
```

### 9.7 Confidence

Confidence must be explained, not just scored.

```text
Confidence: High

Reason:
Alert, asset, MITRE, and topology evidence all align. Missing forensic image prevents certainty.
```

### 9.8 Recommended Next Questions

```text
- Show me the attack path from dev-0575.
- Which accounts touched dev-0575?
- What systems are reachable from dev-0575?
- Generate an executive incident summary.
```

---

## 10. Investigation Acceptance Algorithm

Pseudo-code:

```python
def evaluate_investigation_request(request, tenant_context):
    scope = classify_scope(request)
    entities = extract_entities(request)
    evidence_plan = build_evidence_plan(scope, entities)

    available = check_available_evidence(evidence_plan, tenant_context)
    missing = evidence_plan.required - available

    if scope.unsupported:
        return reject("Unsupported investigation type")

    if not entities and scope.requires_entities:
        return reject("Could not identify relevant assets, alerts, paths, or vulnerabilities")

    if missing.blocks_conclusion:
        return reject(
            reason="Missing required evidence",
            missing_evidence=missing
        )

    estimated_confidence = estimate_initial_confidence(available, missing)

    if estimated_confidence < ACCEPTANCE_THRESHOLD:
        return reject("Expected confidence too low")

    return accept(
        scope=scope,
        available_evidence=available,
        missing_evidence=missing,
        estimated_confidence=estimated_confidence
    )
```

---

## 11. Investigation Types

### 11.1 Alert Investigation

Input:

```text
Investigate alert A123
```

Outputs:

- Is this likely benign, suspicious, or urgent?
- What asset/user is involved?
- What attack path context exists?
- What should be done first?

### 11.2 Attack Path Investigation

Input:

```text
Explain this attack path
```

Outputs:

- Why the path exists
- Whether it is realistic
- Which step is weakest
- Which remediation breaks the path
- What crown jewels are affected

### 11.3 Vulnerability Investigation

Input:

```text
Should I patch CVE-X first?
```

Outputs:

- Affected assets
- Exploitability
- Reachability
- Crown jewel proximity
- Recommendation priority

### 11.4 Identity Investigation

Input:

```text
What is the blast radius of this account?
```

Outputs:

- Privilege relationships
- Reachable assets
- Attack paths enabled
- Recommended privilege reduction

### 11.5 Daily Brief Investigation

Input:

```text
What's new today?
```

Outputs:

- New paths
- New critical alerts
- New vulnerabilities
- New exposures
- Most important decisions today

### 11.6 Comparative Remediation Investigation

Input:

```text
Why fix A before B?
```

Outputs:

- Risk reduction comparison
- Effort estimate
- Crown jewel impact
- Confidence
- Recommendation ranking

---

## 12. Conversation Handling Inside an Investigation

Once an investigation is accepted, follow-up questions remain inside the same investigation until:

- The user closes it
- The topic changes substantially
- The system determines a new investigation is needed
- The investigation reaches completion

Examples of same-investigation follow-ups:

```text
Why?
Show me evidence.
What assumptions are you making?
What would invalidate this?
What is the blast radius?
Generate a report.
Compare with recommendation #2.
```

These should not consume additional credits.

---

## 13. Topic Change Detection

Create a new investigation if the user moves from one security problem to another.

Same investigation:

```text
Investigate dev-0575 ransomware alert.
Why do you think it is ransomware?
Show the evidence.
What should I do first?
```

New investigation:

```text
Now analyze our PowerSchool exposure.
```

The system should ask:

```text
This appears to be a different investigation. Start a new Security Investigation?
```

---

## 14. Quality Bar

PathDefend should optimize for:

- Accuracy
- Relevance
- Concision
- Evidence support
- Actionability
- Inspectability
- Honesty about uncertainty

PathDefend should avoid:

- Generic cybersecurity advice
- Long verbose summaries
- Unsupported claims
- Hidden reasoning
- Hallucinated evidence
- Overconfident conclusions
- Recommendations without business impact

---

## 15. Confidence Scoring

Confidence should be based on evidence completeness and consistency.

Example factors:

| Factor | Impact |
|---|---|
| Direct alert evidence | Increases confidence |
| Confirmed reachability | Increases confidence |
| Known exploited vulnerability | Increases confidence |
| Crown jewel mapping | Increases business relevance |
| Missing identity data | Decreases confidence |
| Stale asset inventory | Decreases confidence |
| Conflicting telemetry | Decreases confidence |
| User-provided assumption only | Decreases confidence |

Confidence labels:

```text
High: Strong evidence from multiple independent sources
Medium: Useful conclusion, but some evidence is missing
Low: Hypothesis only; not enough for strong recommendation
Insufficient: Do not complete as billable investigation
```

---

## 16. Rejection Is a Feature

The system must be willing to say:

```text
I cannot produce a trusted conclusion from the available data.
```

This is not a failure.

This is part of the trust model.

Rejected investigations should help the customer understand what data is missing.

Example:

```text
No charge.

I need at least one of the following to complete this investigation:
- firewall reachability
- identity relationships
- vulnerability scan data
- asset criticality
```

---

## 17. Integration With External Ticketing

PathDefend should support linking investigations to external workflow systems.

Possible integrations:

- Jira
- ServiceNow
- Microsoft Sentinel Incidents
- Splunk
- Zendesk
- Freshservice
- GitHub Issues

Fields to sync:

- external ticket ID
- investigation status
- conclusion
- recommended actions
- evidence summary
- report link
- billable status

Do not overwrite the external ticket as the source of truth for customer workflow.

PathDefend owns reasoning.

Jira/ServiceNow owns task workflow.

---

## 18. Credit Model

### 18.1 Billing Rules

```text
Base subscription:
- dashboard
- connectors
- attack path engine
- daily brief
- limited investigations

Investigation credits:
- consumed only on accepted and completed investigations
- not consumed for rejected investigations
- not consumed for insufficient-evidence closures
```

### 18.2 K-12 SLCGP-Aligned Pricing Model

K-12 school districts can fund PathDefend through SLCGP (State and Local Cybersecurity Grant Program) subgrants. SLCGP subgrants to local governments typically run $50k–$250k per district. PathDefend at $5k–$15k/year is 5–10% of a subgrant — a small, easy-to-justify line item.

The constraint is not price. It is whether the invoice maps to NIST CSF eligible activities.

**Per-device annual pricing:**

| Component | Price | NIST CSF mapping |
|-----------|-------|-----------------|
| Platform (attack path engine, parsers, dashboard, board reports) | $2/device/year | Identify — ID.AM, ID.RA |
| Investigation credits | $25/investigation | Detect — DE.CM / Respond — RS.AN |
| Grant application support language | Included | Eligible planning activity |

**Example district — 2,000 devices:**

```text
2,000 devices × $2.00/year     =  $4,000/year base
50 investigations × $25        =  $1,250/year
──────────────────────────────────────────────
Total                          =  $5,250/year
```

**Reference tiers:**

| District size | Devices | Estimated annual |
|---------------|---------|-----------------|
| Small         | 500     | ~$1,500         |
| Mid-size      | 2,000   | ~$5,250         |
| Large         | 8,000   | ~$18,500        |
| Very large    | 20,000  | ~$45,000        |

**Multi-year prepay (grant-friendly):**

SLCGP grants are often 2–3 year awards. PathDefend offers a 3-year prepay at 15% discount. The district invoices the full 3 years to the grant in year one.

```text
3-year prepay example (2,000-device district):
$5,250 × 3 × 0.85  =  $13,388 total  (~$4,463/year effective)
```

### 18.3 Grant Invoice Language

Every PathDefend contract ships with pre-written SLCGP invoice language:

```text
"Attack path analysis and continuous vulnerability assessment platform
aligned to NIST CSF Identify (ID.AM, ID.RA) and Detect (DE.CM) functions.
Supports SLCGP eligible activities under DHS CISA K-12 Cybersecurity
Guidance. Enables school districts to identify exploitable attack paths
across endpoint, identity, network, and application layers without
deploying additional agents or replacing existing security tools."
```

This language is included in every contract for the district's grant writer to paste directly into their subgrant application.

### 18.4 Billing Principles

```text
- Per-device pricing: charged on enrolled device count at contract start
- Investigation credits: consumed only on completed billable investigations
- Rejected investigations: no charge
- Insufficient-evidence closures: no charge
- Follow-up questions within an open investigation: no charge
- Multi-year prepay: 15% discount, full invoice in year one for grant purposes
```

---

## 19. Internal Implementation Architecture

```text
User / Ticket / Alert
        ↓
Investigation Orchestrator
        ↓
Scope Classifier
        ↓
Entity Resolver
        ↓
Evidence Planner
        ↓
Evidence Collectors
        ↓
Graph Query Engine
        ↓
Reasoning Engine
        ↓
Recommendation Optimizer
        ↓
Narrative Generator
        ↓
Evidence Renderer
        ↓
Billing Gate
```

---

## 20. Core Components

### 20.1 Investigation Orchestrator

Responsibilities:

- Create investigation record
- Manage status transitions
- Call subcomponents
- Persist evidence and reasoning
- Enforce billing rules

### 20.2 Scope Classifier

Determines type:

```text
alert
asset
vulnerability
identity
attack_path
daily_brief
comparative_remediation
general_question
```

### 20.3 Entity Resolver

Maps natural language to tenant objects:

```text
dev-0575 → asset_id
T1486 → MITRE technique
CVE-2024-3400 → vulnerability
PowerSchool → crown jewel
```

### 20.4 Evidence Planner

Determines required evidence.

Example for ransomware:

```text
Required:
- relevant alerts
- affected assets
- reachable systems
- user/account activity

Helpful:
- vulnerability context
- identity relationships
- backup status
- historical baseline
```

### 20.5 Evidence Collectors

Fetch evidence from:

- Postgres
- Neo4j
- vector store
- alert store
- vulnerability store
- identity graph
- asset inventory
- external APIs

### 20.6 Graph Query Engine

Runs graph queries:

- shortest paths to crown jewels
- blast radius
- upstream/downstream reachability
- path count reduction
- critical edge identification
- remediation simulation

### 20.7 Reasoning Engine

Produces structured claims, evidence, and inference steps.

The LLM may help express reasoning, but should not invent facts.

### 20.8 Recommendation Optimizer

Ranks actions by:

- risk reduction
- crown jewel protection
- exploit likelihood
- effort
- urgency
- confidence

### 20.9 Narrative Generator

Turns structured reasoning into concise, readable output.

### 20.10 Billing Gate

Charges only when:

- investigation status is `completed`
- billable is true
- required artifacts exist
- no rejection or insufficient evidence flag is present

---

## 21. Recommended API Endpoints

```http
POST /api/v1/investigations
GET /api/v1/investigations
GET /api/v1/investigations/{id}
POST /api/v1/investigations/{id}/accept
POST /api/v1/investigations/{id}/reject
POST /api/v1/investigations/{id}/messages
POST /api/v1/investigations/{id}/complete
POST /api/v1/investigations/{id}/close
GET /api/v1/investigations/{id}/evidence
GET /api/v1/investigations/{id}/report
```

---

## 22. Frontend UX

### Investigation Intake Card

Show:

- investigation title
- estimated scope
- available evidence
- missing evidence
- expected outputs
- credit impact
- accept/reject state

### Investigation Workspace

Tabs:

```text
Summary
Chat
Evidence
Attack Paths
Recommendations
Report
```

### Completion Card

Show:

```text
Status: Completed
Billable: Yes
Credit consumed: 1
Confidence: High
Main recommendation: Isolate dev-0575
Evidence items: 12
Attack paths involved: 4
```

### Rejection Card

Show:

```text
Status: Rejected
Billable: No
Reason: Missing identity and topology data
Suggested connector: Entra ID and firewall rules
```

---

## 23. Guardrails

The AI must not:

- invent assets
- invent alerts
- invent vulnerabilities
- claim reachability without graph evidence
- claim exploitability without evidence
- recommend destructive changes without warning
- hide missing data
- overstate confidence
- charge for unsupported conclusions

The AI must:

- cite evidence IDs
- distinguish fact from hypothesis
- state assumptions
- describe what would invalidate the conclusion
- recommend next steps
- show confidence
- admit insufficiency

---

## 24. Example Investigation

### Input

```text
Investigate high severity alert T1486 on dev-0575.
```

### Acceptance

```text
Accepted. This will be treated as a possible ransomware investigation.

Available evidence:
- Defender alert T1486
- Asset dev-0575
- Vulnerability context
- Attack path graph
- Identity edges

Expected output:
- incident narrative
- attack path impact
- containment recommendation
- evidence chain
```

### Final Output

```text
Conclusion:
Treat dev-0575 as a possible ransomware-stage incident.

Proof:
1. Defender reported T1486 on dev-0575.
2. T1486 maps to data encryption for impact.
3. dev-0575 has reachable paths to two internal file services.
4. Credential abuse was observed on two related endpoints.
5. The combination supports active incident handling rather than routine alert review.

Recommendation:
Immediately isolate dev-0575 and preserve forensic evidence.

Confidence:
High.

Limitations:
No EDR process tree was available. Forensic certainty requires endpoint timeline review.
```

### Billing

```text
Billable: true
Investigation credits consumed: 1
```

---

## 25. Engineering Principle

PathDefend is not paid for generating text.

PathDefend is paid for delivering defensible security conclusions.

Therefore:

> **Every billable investigation must produce a conclusion that is supported by evidence, reasoning, confidence, and action.**

This is the trust foundation of PathDefend.
