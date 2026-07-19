# PathDefend QA Agent — Build Plan

Automated UI validation agent that runs Playwright against a live PathDefend environment, asserting known-correct values from the synthetic AI tenant district data.

---

## Why This Exists

The AI tenant validates the **backend pipeline** (upload → parse → Neo4j → attack paths API).
The QA agent validates the **frontend** — does the UI correctly display, interact with, and respond to that data?

Because we have synthetic districts with *deterministic, known data*, every assertion can be precise:
- Not "the page loaded" — but "CVE-2023-46604 appears as Critical on sis-server.lusd.local"
- Not "some attack paths are shown" — but "AP-K12-003 is present and labeled correctly"

This is the difference between a smoke test and a real regression suite.

---

## Architecture Overview

```
QA Agent (Playwright + Python)
  │
  ├── Authenticates as Lakewood CTO (read-only, owner role)
  ├── Navigates every page in the PathDefend dashboard
  ├── Asserts values against known Lakewood district state
  ├── Reports PASS/FAIL per page/check to qa_log.jsonl
  └── Optionally screenshots on failure → S3
```

**Trigger:** After every ECS deploy (CDK pipeline hook) OR on-demand via CLI.
**Tenant:** Lakewood CTO user (`msantos@lusd.local`) — read-only, never uploads.
**Environment:** Production (`https://app.pathdefend.com`) — same as real users.
**State dependency:** Requires AI tenant to have completed at least one advance cycle (sim_date ≥ 2025-08-04).

---

## Tech Stack

| Component | Choice | Reason |
|-----------|--------|--------|
| Browser automation | **Playwright (Python)** | Same language as AI tenant; async-native; better than Selenium for modern SPAs |
| Test runner | **pytest + pytest-playwright** | Native Playwright integration, fixture system, parallel test execution |
| Assertions | **Playwright `expect()`** | Built-in retry logic, readable failure messages |
| Reporting | **JSONL log** + pytest HTML report | Consistent with AI tenant log format |
| Screenshots | **Playwright auto-screenshot on failure** | Saved to `qa/screenshots/{date}/` |
| Auth | **Cognito USER_PASSWORD_AUTH via Playwright form** | Same flow as real users |
| Config | **`.env` + `qa/config.py`** | Shares AI tenant `.env` credentials |

---

## Repository Layout

```
ai_tenant/
├── qa/
│   ├── conftest.py              ← Playwright fixtures, auth setup, page factory
│   ├── config.py                ← QA config (URLs, credentials, expected values)
│   ├── runner.py                ← CLI entry point: python -m qa.runner
│   ├── pages/                   ← Page Object Model
│   │   ├── base_page.py         ← Shared navigation, wait helpers
│   │   ├── login_page.py
│   │   ├── dashboard_page.py
│   │   ├── attack_paths_page.py
│   │   ├── scans_page.py
│   │   ├── vulnerabilities_page.py
│   │   ├── assets_page.py  (inventory)
│   │   ├── alerts_page.py
│   │   ├── network_page.py
│   │   ├── chatbot_page.py
│   │   ├── templates_page.py
│   │   ├── integrations_page.py
│   │   ├── report_page.py
│   │   └── settings_page.py
│   ├── tests/
│   │   ├── test_auth.py
│   │   ├── test_dashboard.py
│   │   ├── test_attack_paths.py
│   │   ├── test_scans.py
│   │   ├── test_vulnerabilities.py
│   │   ├── test_assets.py
│   │   ├── test_alerts.py
│   │   ├── test_network.py
│   │   ├── test_chatbot.py
│   │   ├── test_templates.py
│   │   ├── test_integrations.py
│   │   ├── test_report.py
│   │   └── test_settings.py
│   ├── expected/
│   │   └── lakewood.py          ← Ground truth values derived from profile.json
│   ├── screenshots/             ← Auto-created; gitignored
│   └── logs/
│       └── qa_log.jsonl         ← One record per run per check
```

---

## Expected Values — Ground Truth

`qa/expected/lakewood.py` is auto-generated from `tenants/lakewood/profile.json` and `district_state/current.json`. This is the source of truth for all assertions.

```python
# qa/expected/lakewood.py
# Auto-generated from profile.json + current.json — do not edit by hand

TENANT_NAME = "Lakewood Unified School District"

# Attack paths — all 4 must be present after any advance cycle
REQUIRED_ATTACK_PATHS = ["AP-K12-001", "AP-K12-002", "AP-K12-003", "AP-K12-004"]

# Permanent vulnerabilities — always present, never patched
PERMANENT_CVES = [
    {"cve": "CVE-2023-46604", "cvss": 9.8, "risk": "Critical", "asset": "sis-server.lusd.local"},
    {"cve": "CVE-2021-34527", "cvss": 8.8, "risk": "High",     "asset": "dc01.lusd.local"},
    {"cve": "CVE-2023-23397", "cvss": 9.8, "risk": "Critical", "asset": "WIN-STAFF-042"},
]

# Permanent servers — always in asset inventory
PERMANENT_SERVERS = [
    "sis-server.lusd.local",
    "dc01.lusd.local",
    "dc02.lusd.local",
    "fileserver01.lusd.local",
    "db01.lusd.local",
    "mail.lusd.local",
]

# Asset count floors (actual count ≥ these after any advance cycle)
MIN_WINDOWS_ENDPOINTS = 570     # 580 initial, some may churn
MIN_CHROMEBOOKS       = 1380    # 1400 initial, small churn
MIN_STAFF_USERS       = 400     # 420 initial, some disabled
MIN_SCANS             = 8       # one full upload cycle minimum

# Scan parser slugs expected in Scans list
EXPECTED_PARSER_SLUGS = [
    "defender_endpoint", "tenable", "active_directory",
    "cisco_meraki", "defender_vuln", "defender_alerts", "chrome_management",
]
```

---

## Page Test Specs

### `test_auth.py`

| Check | Assertion |
|-------|-----------|
| Login page loads | `https://app.pathdefend.com/login` returns 200, form visible |
| Valid credentials → redirect | After submitting CTO creds, redirected to `/dashboard` or `/attack-paths` |
| Wrong password → error | Error message visible, no redirect |
| Token refresh | Navigate away, wait 55 min (skip in prod; mock token expiry in unit test) |
| Logout clears session | After sign out, visiting `/dashboard` redirects to `/login` |

---

### `test_dashboard.py`

| Check | Assertion |
|-------|-----------|
| Tenant name displayed | `"Lakewood Unified School District"` visible in sidebar/header |
| Risk score visible | Numeric score present, between 0–10 |
| Attack path count widget | Shows ≥ 4 paths |
| Asset count widget | Shows ≥ `MIN_WINDOWS_ENDPOINTS + MIN_CHROMEBOOKS` |
| Vuln count widget | Shows ≥ 3 (permanent CVEs) |
| Trend chart renders | SVG/Canvas element present, not empty |
| No error toasts | No `.toast-error` or `.alert-error` elements visible |

---

### `test_attack_paths.py` _(highest priority)_

| Check | Assertion |
|-------|-----------|
| Page loads | `/attack-paths` route renders within 5s |
| All 4 K-12 paths present | Each of `REQUIRED_ATTACK_PATHS` appears in the path list |
| AP-K12-003 shows correct entry | Entry node text contains `"sis-server"` or `"internet-facing"` |
| Date picker functional | Selecting yesterday's date re-fetches and shows results |
| Graph tab renders nodes | Switching to Graph view: node elements present in SVG/Canvas |
| Graph tab — server node visible | Node labeled `"sis-server"` or `"dc01"` present in graph |
| List tab shows severity badges | Each path row has a severity chip (Critical / High / Medium) |
| Path detail panel opens | Clicking a path opens a side panel with techniques listed |
| MITRE technique IDs shown | Panel contains at least one `T\d{4}` pattern |
| Daily Snapshot toggle | "Daily Snapshot" / "Scan Graph" buttons both clickable |
| Empty state handled | If date with no data selected, empty state message shown (not crash) |

**Graph node assertion strategy:**

The attack path graph is rendered as SVG or Canvas. Playwright can query SVG text elements:

```python
# SVG-based graph (React Flow / D3)
await expect(page.locator("svg text", has_text="sis-server")).to_be_visible()

# Canvas-based graph — take screenshot + pixel comparison OR
# check the underlying data endpoint instead:
paths = await page.evaluate("() => window.__ATTACK_PATHS__")  # if exposed
```

If the graph uses Canvas (no DOM text nodes), fall back to asserting the *list view* for data correctness and use screenshot comparison for graph regression.

---

### `test_scans.py`

| Check | Assertion |
|-------|-----------|
| Scans page loads | Table/list of scans visible |
| Scan count ≥ MIN_SCANS | Row count in table ≥ 8 |
| All parser slugs present | Each of `EXPECTED_PARSER_SLUGS` appears in the Name column at least once |
| All scans `completed` | No row shows status `failed` or `pending` |
| Scan date column correct | Dates are in range `2025-08-04` to current sim_date |
| Scan detail opens | Clicking a scan row opens detail view |
| Detail shows asset count | `assets_discovered` > 0 in detail |
| Detail shows attack paths | `attack_paths` list in detail not empty for defender_endpoint scan |
| Upload button visible | "Upload Scan" / "New Scan" button present (IT Admin role only — skip for CTO) |

---

### `test_vulnerabilities.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Vulnerability list visible |
| CVE-2023-46604 present | Row with `CVE-2023-46604` visible |
| CVE-2023-46604 is Critical | Risk badge reads `Critical` |
| CVE-2023-46604 asset correct | Asset column shows `sis-server` |
| CVE-2023-23397 present | Row visible with CVSS 9.8 |
| CVE-2021-34527 present | Row visible |
| Sort by CVSS works | After sort, first row has highest CVSS |
| Filter by Critical works | After filter, only Critical rows visible |
| Vuln detail panel | Clicking a CVE opens panel with CVE description |

---

### `test_assets.py` (Inventory)

| Check | Assertion |
|-------|-----------|
| Page loads | Asset list/table visible |
| Minimum asset count | Total count shown ≥ `MIN_WINDOWS_ENDPOINTS` |
| All permanent servers present | Each FQDN in `PERMANENT_SERVERS` findable via search |
| sis-server shows internet-facing | `sis-server` row has internet-facing indicator |
| Server filter works | Filtering by type=Server narrows list to servers only |
| Search by hostname | Typing `dc01` in search shows `dc01.lusd.local` |
| Asset detail panel | Clicking asset opens panel with IP, OS, risk score |
| Chromebook count visible | Chromebook filter/tab shows ≥ `MIN_CHROMEBOOKS` |

---

### `test_alerts.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Alerts list visible or empty state message |
| Alert count ≥ 0 | No crash, count shown |
| Alert detail opens | If alerts present, clicking one opens detail |
| Severity filter works | Filtering by severity narrows results |

---

### `test_network.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Network topology or connection list visible |
| Student → Server VLAN edge present | Connection from `10.2.x.x` to `10.4.x.x` visible (AP-K12-004 source) |
| Vendor → SIS edge present | Connection to `sis-server` internal IP visible |
| Protocol labels shown | Edge labels include SMB / RDP / Kerberos etc. |

---

### `test_chatbot.py`

| Check | Assertion |
|-------|-----------|
| Chat UI loads | Message input and send button visible |
| Send message → response | Typing "What are my critical vulnerabilities?" and sending produces a non-empty response within 30s |
| Response contains CVE | Response text contains `CVE-` pattern |
| Response not an error | No "I'm sorry, I encountered an error" text |
| Conversation history | After 2 messages, both messages visible in thread |
| New conversation | "New Chat" button creates empty thread |
| Streaming renders | Text streams in progressively (not all-at-once after timeout) |

---

### `test_templates.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Template cards/list visible |
| K-12 template present | Card labeled `K-12` or `K12` or `School District` visible |
| PowerSchool template present | Template referencing PowerSchool breach visible |
| Template detail opens | Clicking a template shows description + attack path list |
| Apply button visible | "Apply" or "Use Template" button present |

---

### `test_integrations.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Integration cards visible |
| Phase 2 badge shown | "Phase 2" or "Coming Soon" label visible |
| 35+ connectors listed | Count of connector cards ≥ 35 |
| Defender card present | Card for Microsoft Defender visible |
| Tenable card present | Card for Tenable visible |
| No broken images | No `<img>` elements with `alt` text from broken src |

---

### `test_report.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Report page renders |
| PDF export button present | "Export PDF" or "Download Report" button visible |
| Report contains tenant name | `"Lakewood Unified"` visible in report preview |
| Attack path section present | Section heading for attack paths visible |
| Risk score shown | Numeric risk score present in report |

---

### `test_settings.py`

| Check | Assertion |
|-------|-----------|
| Page loads | Settings form visible |
| Tenant name displayed | `"Lakewood Unified School District"` in org name field |
| Email displayed | `msantos@lusd.local` in profile field |
| Save button present | Submit/save button visible |
| Password change form | Change password section present |
| Invite member form | "Invite" or "Add Member" section visible (owner-only) |
| Team members list | `jsmith@lusd.local` visible in members list |

---

## Auth & Session Strategy

```python
# conftest.py

@pytest.fixture(scope="session")
def browser_context(playwright):
    """
    Single authenticated browser context reused across all tests.
    Logs in once via Cognito form, stores session state to qa/auth_state.json.
    """
    browser = playwright.chromium.launch(headless=True)
    context = browser.new_context()
    page = context.new_page()

    # Login
    page.goto(f"{FRONTEND_URL}/login")
    page.fill("[name=email]", CTO_EMAIL)
    page.fill("[name=password]", CTO_PASSWORD)
    page.click("[type=submit]")
    page.wait_for_url(f"{FRONTEND_URL}/**", timeout=15_000)

    # Persist auth state
    context.storage_state(path="qa/auth_state.json")
    yield context
    browser.close()

@pytest.fixture
def page(browser_context):
    """Fresh page per test, sharing the authenticated context."""
    page = browser_context.new_page()
    page.on("pageerror", lambda err: pytest.fail(f"Browser JS error: {err}"))
    yield page
    page.close()
```

---

## Handling the Graph Visualization

The attack path graph is the hardest element to assert. Three-tier strategy:

**Tier 1 — DOM assertions (preferred):**
If the graph uses React Flow or similar SVG-based library, text nodes are in the DOM:
```python
await expect(page.locator("svg text", has_text="sis-server")).to_be_visible(timeout=10_000)
```

**Tier 2 — Data layer assertion:**
Assert the underlying API response rather than the visual rendering:
```python
response = await page.request.get(f"{API_URL}/api/v1/attack-paths/", headers=auth_headers)
paths = response.json()
slugs = [p["slug"] for p in paths]
assert "AP-K12-003" in slugs
```

**Tier 3 — Screenshot regression:**
Take a baseline screenshot, compare pixel diff on subsequent runs:
```python
await expect(page.locator(".attack-path-graph")).to_have_screenshot("attack-paths-baseline.png", threshold=0.05)
```

Use Tier 2 as the primary correctness check, Tier 1 for visible rendering, Tier 3 for visual regressions.

---

## CLI Entry Point

```bash
# Run full suite (all pages)
python -m qa.runner --tenant lakewood

# Run specific test module
python -m qa.runner --tenant lakewood --test attack_paths

# Headed mode (show browser — useful for debugging)
python -m qa.runner --tenant lakewood --headed

# Run after deploy (CI/CD hook)
python -m qa.runner --tenant lakewood --on-failure screenshot --report qa/logs/report.html
```

---

## QA Log Format

Consistent with the AI tenant audit log:

```jsonl
{
  "run_id": "qa-2025-08-04T09:00:00Z",
  "tenant_slug": "lakewood",
  "sim_date": "2025-08-04",
  "page": "attack_paths",
  "check": "all_k12_paths_present",
  "result": "PASS",
  "detail": "Found: AP-K12-001, AP-K12-002, AP-K12-003, AP-K12-004",
  "duration_ms": 1240
}
{
  "run_id": "qa-2025-08-04T09:00:00Z",
  "tenant_slug": "lakewood",
  "sim_date": "2025-08-04",
  "page": "vulnerabilities",
  "check": "cve_2023_46604_present",
  "result": "FAIL",
  "detail": "CVE-2023-46604 not found in vulnerability list",
  "screenshot": "qa/screenshots/2025-08-04/vuln_fail_01.png",
  "duration_ms": 3102
}
```

---

## Integration with AI Tenant Pipeline

```
Daily cycle:
  1. DailyEngine advances state
  2. ITAdminAgent uploads scans → all completed ✓
  3. [NEW] QAAgent.run_suite() → validates UI reflects new data
  4. Auditor validates attack paths via API

Weekly (Monday):
  1–3 above
  4. Full audit (Layer 1–3)
  5. CSAT scoring
  6. PM analysis
```

The QA agent runs *after* upload completes and *before* the auditor, so a UI regression shows up in the same day's log as the upload.

---

## Phased Build Order

### Phase 1 — Foundation (build first)
- [ ] `conftest.py` — auth fixture, page factory, screenshot on failure
- [ ] `config.py` — credentials, URLs, expected values from profile.json
- [ ] `pages/base_page.py` — shared nav, wait helpers
- [ ] `pages/login_page.py` + `test_auth.py`
- [ ] `pages/attack_paths_page.py` + `test_attack_paths.py` ← highest value
- [ ] `pages/scans_page.py` + `test_scans.py`
- [ ] `qa/runner.py` — CLI, JSONL logging

### Phase 2 — Data validation
- [ ] `test_vulnerabilities.py`
- [ ] `test_assets.py`
- [ ] `test_alerts.py`
- [ ] `test_dashboard.py`
- [ ] `expected/lakewood.py` generator (reads current.json → produces expected values)

### Phase 3 — Full coverage
- [ ] `test_network.py`
- [ ] `test_chatbot.py`
- [ ] `test_templates.py`
- [ ] `test_integrations.py`
- [ ] `test_report.py`
- [ ] `test_settings.py`

### Phase 4 — CI/CD integration
- [ ] CDK deploy pipeline hook → trigger QA run post-deploy
- [ ] Screenshot diff regression on attack path graph
- [ ] Westridge tenant second suite (validates different tool stack renders correctly)
- [ ] Failure alerting (SNS → email/Slack)

---

## Dependencies

```
# ai_tenant/qa/requirements.txt
playwright>=1.45.0
pytest>=8.0.0
pytest-playwright>=0.5.0
pytest-html>=4.0.0
pytest-xdist>=3.0.0     # parallel test execution
python-dotenv>=1.0.0
```

Install Playwright browsers once:
```bash
cd ai_tenant
pip install -r qa/requirements.txt
playwright install chromium
```

---

## Known Risks & Mitigations

| Risk | Mitigation |
|------|------------|
| Graph is Canvas-based (no DOM text) | Use Tier 2 API assertion + Tier 3 screenshot diff |
| Playwright flakiness on dynamic content | `expect()` has built-in auto-retry; add explicit `wait_for_load_state("networkidle")` |
| Cognito session expires mid-suite | Re-auth fixture with 55-min refresh check |
| Frontend URL changes after deploy | Read `NEXT_PUBLIC_API_URL` from CDK outputs, not hardcoded |
| Test interferes with real tenant data | QA uses CTO (read-only) — no uploads, no mutations |
| False failures during backend restart | Add pre-flight health check: `GET /health` must return 200 before suite starts |
