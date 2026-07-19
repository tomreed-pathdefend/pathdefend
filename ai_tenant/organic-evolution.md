# AI Tenant — Organic Evolution

## The Problem With Weekly Snapshots

The original design uploads a fresh set of files every Monday. This is wrong in a fundamental way:

A real district never pauses. At 2:17pm on a Tuesday, a staff laptop triggers a Defender alert. At 6:43am on a Thursday, a teacher's account fails to log in three times from an unusual IP. At 9:02am on a Wednesday, a new Chromebook gets enrolled. At 11pm on a Friday, Tenable publishes a new CVE affecting the SIS server.

None of these wait for Monday.

If PathDefend only sees weekly snapshots, it is not being tested as a real product. It is being tested as a batch processor. Real school districts need a tool that reflects their environment as it actually evolves — and the AI tenant must simulate exactly that.

---

## The Living District Model

The synthetic district is a **continuously evolving state machine**. It does not have a "current state" — it has a **history of state changes**, each timestamped, each logged permanently.

```
district_state/
  current.json          ← current snapshot of all assets, users, vulns
  changelog/
    2026-07-07.jsonl    ← all events that occurred on July 7
    2026-07-08.jsonl    ← all events that occurred on July 8
    2026-07-09.jsonl    ← ...
    ...
```

Every change to the district — a device enrolled, a CVE discovered, an alert fired, a user disabled — is written to the changelog as a timestamped event. The current state is always derivable from replaying the changelog from the beginning.

**Monday's upload is just a snapshot of the living state — not the source of truth.**

---

## The Daily State Engine

A lightweight process runs daily at 12:01am and generates that day's organic events:

```python
# src/state_engine/daily_engine.py

class DailyEngine:
    def run(self, date: datetime):
        events = []
        events += self._device_events(date)       # enrollments, removals, offline
        events += self._vulnerability_events(date) # new CVEs, patches applied
        events += self._alert_events(date)         # Defender/Sentinel alerts
        events += self._authentication_events(date)# logons, failures, anomalies
        events += self._network_events(date)       # new connections, blocked traffic
        events += self._identity_events(date)      # new users, disabled accounts
        events += self._incident_events(date)      # random incidents (rare)

        self._write_changelog(date, events)
        self._update_current_state(events)
```

Each event type has a **realistic frequency distribution** — not random, but time-aware and seasonally correct.

---

## Event Types

### Device Events

| Event | Frequency | When | Details |
|-------|-----------|------|---------|
| `DEVICE_ENROLLED` | 2-4/week | Weekdays only, 7am-3pm | New Chromebook, laptop, or iPad added to MDM |
| `DEVICE_REMOVED` | 1-2/week | Weekdays only | Device decommissioned, stolen report, or transferred |
| `DEVICE_OFFLINE` | 3-8/week | Any day | Device hasn't checked in for 3+ days |
| `DEVICE_BACK_ONLINE` | 2-5/week | Monday morning peak | Offline devices reconnect |
| `DEVICE_QUARANTINED` | 0-1/week | Rare | EDR isolated a device (active incident) |
| `DEVICE_RELEASED` | 0-1/week | Follows quarantine | Device released after investigation |

**Time-aware patterns:**
- Enrollment peaks: first week of school year (August), after winter break (January)
- Removals peak: end of school year (June)
- Offline devices peak on weekends (devices left at home, not checking in)
- Monday mornings: high `DEVICE_BACK_ONLINE` as students return

**Example event:**
```json
{
  "timestamp": "2026-09-03T08:47:22Z",
  "event_type": "DEVICE_ENROLLED",
  "source": "chrome_management",
  "details": {
    "device_id": "chrome-1401",
    "serial": "5CD9876543",
    "model": "Acer Chromebook 314",
    "org_unit": "/Students/Grade-10",
    "assigned_user": "student.new1@lusd.edu",
    "location": "Main Campus"
  }
}
```

---

### Vulnerability Events

| Event | Frequency | When | Details |
|-------|-----------|------|---------|
| `CVE_PUBLISHED` | 3-8/week | Any day | New CVE from NVD affects a district asset |
| `PATCH_APPLIED` | 5-12/week | Weekdays, Tue/Wed peak | IT team patches a vulnerability |
| `PATCH_FAILED` | 0-2/week | Rare | Patch applied but did not remediate |
| `VULN_SCAN_COMPLETE` | 1-2/week | Wednesday/Thursday | Tenable scan cycle finishes |
| `CRITICAL_CVE_FLAGGED` | 0-1/month | Rare but important | CISA KEV or CVSS ≥ 9.0 on critical asset |

**Critical constraint:** `CVE-2023-46604` on `sis-server.lusd.local` is never patched. `PATCH_APPLIED` events never target this CVE. This ensures AP-K12-003 fires every week permanently.

**Example event:**
```json
{
  "timestamp": "2026-07-09T14:22:07Z",
  "event_type": "CVE_PUBLISHED",
  "source": "tenable",
  "details": {
    "cve_id": "CVE-2024-38063",
    "cvss": 9.8,
    "affected_asset": "dc01.lusd.local",
    "description": "Windows TCP/IP Remote Code Execution",
    "kev_listed": false
  }
}
```

---

### Alert Events

| Event | Frequency | When | Details |
|-------|-----------|------|---------|
| `DEFENDER_ALERT_FIRED` | 3-8/week | School hours peak | Suspicious activity on endpoint |
| `SENTINEL_INCIDENT_CREATED` | 1-3/week | Any | SIEM correlated multiple alerts |
| `ALERT_RESOLVED` | 2-6/week | Within 24-48h of alert | IT team cleared the alert |
| `ALERT_ESCALATED` | 0-1/month | Rare | Alert escalated to incident |

**Time-aware patterns:**
- Phishing alerts peak Monday-Wednesday mornings (staff reading weekend email)
- After-hours alerts (9pm-6am) are automatically suspicious
- Defender alerts spike after major phishing campaigns in the news

**Example event:**
```json
{
  "timestamp": "2026-07-07T10:17:43Z",
  "event_type": "DEFENDER_ALERT_FIRED",
  "source": "defender_alerts",
  "details": {
    "alert_id": "alert-2026-07-07-001",
    "device_id": "dev-042",
    "device_name": "WIN-STAFF-042",
    "title": "Suspicious PowerShell execution",
    "severity": "Medium",
    "mitre_technique": "T1059.001",
    "category": "Execution",
    "status": "New"
  }
}
```

---

### Authentication Events

| Event | Frequency | When | Details |
|-------|-----------|------|---------|
| `LOGIN_SUCCESS` | 500-1500/day | School hours peak | Normal staff/student logons |
| `LOGIN_FAILURE` | 20-80/day | Any | Wrong password, expired account |
| `LOGIN_SUSPICIOUS` | 0-3/week | Any | Unusual IP, location, or time |
| `MFA_CHALLENGE` | 50-200/day | School hours | MFA prompts for cloud apps |
| `ACCOUNT_LOCKED` | 1-5/week | Morning peak | Too many failed attempts |
| `OFF_HOURS_LOGIN` | 2-8/week | 9pm-5am | Could be legitimate or suspicious |
| `VENDOR_ACCESS` | 1-3/week | Business hours | `vendor.ps` authenticates to SIS |

**Critical fixture:** `vendor.ps` authenticates via RDP (LogonType 10) from external IP `203.0.113.50` approximately twice per week. This is the PowerSchool vendor access pattern — always present, always logged.

**Example event:**
```json
{
  "timestamp": "2026-07-08T23:14:51Z",
  "event_type": "LOGIN_SUSPICIOUS",
  "source": "windows_event_logon",
  "details": {
    "username": "jsmith",
    "event_id": 4624,
    "logon_type": 10,
    "source_ip": "185.220.101.45",
    "workstation": "UNKNOWN",
    "reason": "off_hours_rdp_from_tor_exit_node"
  }
}
```

---

### Network Events

| Event | Frequency | When | Details |
|-------|-----------|------|---------|
| `NEW_CONNECTION_PATTERN` | 2-5/week | Any | New src→dst pair not seen before |
| `BLOCKED_SCAN` | 5-20/week | Any | External scanner hitting the firewall |
| `LATERAL_MOVEMENT_DETECTED` | 0-1/month | Rare | Unusual east-west traffic pattern |
| `DNS_ANOMALY` | 0-2/week | Any | Unusual DNS query pattern |
| `BANDWIDTH_SPIKE` | 1-3/week | School hours | Large file transfer or streaming |

**Critical fixture:** Student VLAN (10.2.x.x) → Server VLAN (10.4.x.x) traffic on port 445 is always present in Meraki logs. This is the flat-network condition that triggers AP-K12-004. It never gets blocked — the misconfiguration is permanent.

---

### Identity Events

| Event | Frequency | When | Details |
|-------|-----------|------|---------|
| `USER_CREATED` | 1-3/week | Weekdays | New hire or student enrollment |
| `USER_DISABLED` | 1-2/week | Weekdays | Departure, leave of absence |
| `GROUP_MEMBERSHIP_CHANGED` | 0-2/week | Weekdays | Promotion, role change |
| `PASSWORD_RESET` | 5-15/week | Monday morning peak | Forgot password over weekend |
| `SERVICE_ACCOUNT_ACTIVITY` | Daily | Business hours | `svc.backup`, `svc.sis` running jobs |

**Critical fixture:** `svc.backup` remains in `Domain Admins` forever. No `GROUP_MEMBERSHIP_CHANGED` event ever removes it from that group. This over-privileged service account is a permanent finding.

---

## Time-Aware Generation

Events are not uniformly distributed. The generator knows what time it is and what season:

### Daily Pattern (School Day)

```
06:00-07:00  Low activity — building systems come online (HVAC, bell systems)
07:00-08:30  Rising — early staff arrivals, first logins
08:30-09:00  Peak login burst — students and staff arrive
09:00-14:00  High sustained — active school day, browsing, alerts
14:00-15:30  Declining — school ends, students leave
15:30-17:00  Staff only — grading, admin work
17:00-20:00  Low — after-school programs, custodians
20:00-06:00  Minimal — only scheduled jobs, vendor access (suspicious if human)
```

### Weekly Pattern

```
Monday      High — week start, devices come back online, catchup email
Tuesday     Normal + patch day (IT typically patches Tuesdays)
Wednesday   Normal + scan day (Tenable scans run Wednesday night)
Thursday    Normal — quiet mid-week
Friday      Declining — early departures, weekend prep
Saturday    Near-zero — only scheduled backups and scans
Sunday      Near-zero — plus Tenable publishes scan results Sunday night
```

### Seasonal Pattern

```
August/September    Enrollment peak — 30-50 new Chromebooks/week
October-November    Steady state
December            Winter break — near-zero for 2 weeks, then burst return
January             Return burst — devices back online, lots of LOGIN events
February-April      Steady state
May-June            End-of-year — device removals, account disabling
July                Summer minimum — IT maintenance window, major patches
```

---

## The Change Log Format

Every event written to the changelog is immutable. Nothing is ever deleted from the changelog.

**File:** `district_state/changelog/YYYY-MM-DD.jsonl`
**Format:** One JSON object per line (JSONL)

```jsonl
{"ts":"2026-07-07T07:14:22Z","type":"LOGIN_SUCCESS","src":"windows_event","user":"jsmith","ip":"10.1.0.5","logon_type":2}
{"ts":"2026-07-07T07:31:08Z","type":"DEVICE_BACK_ONLINE","src":"defender","device":"WIN-STAFF-023","last_seen":"2026-07-04T17:22:00Z"}
{"ts":"2026-07-07T08:02:47Z","type":"DEVICE_ENROLLED","src":"chrome_management","device":"chrome-1401","user":"student.new1@lusd.edu"}
{"ts":"2026-07-07T08:47:11Z","type":"CVE_PUBLISHED","src":"tenable","cve":"CVE-2024-38063","cvss":9.8,"asset":"dc01.lusd.local"}
{"ts":"2026-07-07T10:17:43Z","type":"DEFENDER_ALERT_FIRED","src":"defender_alerts","device":"WIN-STAFF-042","technique":"T1059.001"}
{"ts":"2026-07-07T11:44:02Z","type":"PATCH_APPLIED","src":"tenable","cve":"CVE-2021-34527","asset":"dc01.lusd.local"}
{"ts":"2026-07-07T14:22:07Z","type":"LOGIN_SUSPICIOUS","src":"windows_event","user":"jsmith","ip":"185.220.101.45","reason":"tor_exit_node"}
{"ts":"2026-07-07T16:08:33Z","type":"USER_DISABLED","src":"active_directory","username":"mwilson","reason":"resignation"}
{"ts":"2026-07-07T23:59:01Z","type":"VENDOR_ACCESS","src":"windows_event","user":"vendor.ps","ip":"203.0.113.50","logon_type":10}
```

Each day's file contains the complete organic history of that day. A security analyst (or the auditor agent) can replay any day in full detail.

---

## How Weekly Exports Are Derived

The Monday upload is **generated from the current living state**, not manufactured fresh. The data generator reads `current.json` and produces export files that reflect exactly what the district looks like at 9:00am Monday.

```python
# generators/weekly_generator.py

def generate_defender_export(state: DistrictState) -> str:
    """
    Generate a Defender CSV reflecting current device state.
    current.json already has the week's accumulated changes applied.
    We just render the current device list in Defender CSV format.
    """
    devices = state.devices["windows_endpoints"] + state.devices["servers"]
    rows = [format_defender_row(d) for d in devices if d["status"] == "active"]
    return to_csv(rows)
```

The export reflects:
- Devices enrolled this week (appear for the first time)
- Devices removed this week (absent from export)
- Risk score changes from new alerts fired this week
- New CVEs discovered this week (appear in Tenable export)

**This means two consecutive Monday exports are always different** — because the district changed organically in between.

---

## The Audit Trail as a Product Feature

The changelog is not just infrastructure — it is a demonstration of what a real district's security posture looks like over time. It can eventually become:

1. **PathDefend Timeline** — a product feature showing how the district's attack surface changed week over week
2. **Incident replay** — for a given attack path, show what the sequence of events looked like leading up to the detection
3. **Trend analysis** — risk score trending over time, driven by real organic changes
4. **Sales asset** — show a prospect what 6 months of a district's security history looks like, and how PathDefend surfaced the critical findings throughout

---

## Updated Architecture: Continuous State Engine

```
DAILY (12:01am every day)
  DailyEngine.run()
    → generates that day's organic events
    → writes to changelog/YYYY-MM-DD.jsonl
    → updates current.json

MONDAY 9:00am
  IT Admin Agent
    → reads current.json
    → generates export files (snapshot of living state)
    → uploads to PathDefend

MONDAY 10:30am
  Auditor Agent
    → validates this week's scans
    → also reads this week's changelog entries
    → correlates: did PathDefend detect things that appeared in the changelog?

RANDOM
  Attacker Agent
    → injects events directly into changelog (as if they happened organically)
    → DailyEngine picks them up and applies them to current state
    → next Monday's export reflects the injected change
```

---

## What Changes in the Other Planning Documents

### `data.md` — update
Weekly variation is now driven by the changelog, not by the generator's random seed. The generator reads current state; it doesn't invent it.

### `schedule.md` — add daily entry
```
DAILY 12:01am  DailyEngine — generate organic events, update changelog
MONDAY 9:00am  IT Admin — snapshot current state → upload
MONDAY 10:30am Auditor — validate + correlate against changelog
```

### `architecture.md` — add state engine component
`src/state_engine/daily_engine.py` is a new component running on a daily schedule alongside the agents.

### `validation.md` — add changelog correlation check (Layer 7)
The auditor should verify that events in the changelog are reflected in PathDefend's scan results. If a CVSS 9.8 CVE appeared in the changelog on Wednesday, Monday's Tenable upload should contain it, and AP-K12-003 should fire.

---

## Accelerated Time Mode

During development and testing, "one day" does not have to be 24 real hours. The district can be advanced by one simulated day in **10 minutes of real time**.

### How It Works

The DailyEngine accepts a `sim_date` parameter instead of using the real clock:

```python
# Run normally (production — real date)
engine.run(date=datetime.today())

# Run in accelerated mode (development — simulate any date)
engine.run(date=datetime(2026, 9, 3))   # simulate first day of school year
engine.run(date=datetime(2026, 12, 20)) # simulate winter break start
engine.run(date=datetime(2027, 3, 15))  # simulate mid-year steady state
```

In development, you can advance 90 simulated days in 90 × 10 minutes = 15 hours. You can reach the "first customer ready" milestone in a single overnight run.

### Each Simulated Day Spawns Fresh Challenges

Every day advance, the engine rolls against the event probability tables and generates new organic events. No two days are the same:

```
Day 1  → 2 new Chromebooks enrolled, 1 Defender alert (T1059.001), vendor.ps logged in
Day 2  → New CVE published (CVSS 7.4) on fileserver, 3 failed logins for jsmith
Day 3  → PATCH_APPLIED to dc01 (PrintNightmare partially remediated), 1 student device offline
Day 4  → Weekend — near-zero activity, 1 scheduled backup job ran, Tenable scan completed
Day 5  → Monday burst — 12 devices back online, 47 password resets, new staff hire enrolled
Day 6  → Sentinel incident created (correlated 3 alerts into lateral movement scenario)
Day 7  → Attacker agent fires — injects new CVSS 9.8 CVE on mail server
...
```

PathDefend must handle every one of these correctly. The product sees a different district every time.

### Challenge Escalation Over Time

As simulated days accumulate, the district's complexity grows:

| Days Simulated | Approximate State |
|---------------|------------------|
| 7 days | ~5 new CVEs, ~15 new alerts, normal baseline established |
| 30 days | ~20 new CVEs, ~2 patched, 1 incident, 8 new devices, 3 departures |
| 90 days | Real drift visible — stale accounts, unpatched critical CVEs accumulating, attack surface growing |
| 180 days | School year transition — summer maintenance burst, then new year enrollment spike |
| 365 days | Full annual cycle — every seasonal pattern exercised once |

This is the most important insight: **a district that has been running for 365 simulated days is a harder test than a district running for 7 days.** The longer it runs, the more edge cases accumulate — stale accounts that should be disabled, CVEs that were never patched, devices that went offline and came back with outdated signatures.

PathDefend must handle not just a freshly-provisioned clean district, but a real district that has been through a full year of organic life.

---

## Why This Matters

A weekly snapshot district is a dead district. It doesn't breathe. It doesn't teach the product anything about real operational conditions.

A living district:
- Has a different device count every Monday (enrollment happened)
- Has a new critical CVE every few weeks (patching is never done)
- Has authentication anomalies at night (vendor access, suspicious logins)
- Has alerts that fire and get resolved, or don't get resolved
- Has a service account that keeps doing suspicious things because nobody noticed

**That is what PathDefend needs to be tested against — a district that is alive.**

The changelog is the heartbeat. As long as new events are being written, the district is alive.
