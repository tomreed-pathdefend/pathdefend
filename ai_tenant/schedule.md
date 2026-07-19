# AI Tenant — Operation Schedule

## Weekly Schedule

```
MONDAY
  09:00  IT Admin Agent — generate and upload all weekly exports
  10:30  Auditor Agent — validate all outputs, write audit report
  14:00  (first Monday only) CTO Agent — monthly dashboard review

WEDNESDAY (every 2 weeks)
  10:00  New Employee Agent — test registration and onboarding flow

RANDOM (1-2x per month, any day/time)
  Attacker Agent — inject new vulnerability or incident into next upload
  Chaos Agent — submit malformed/edge-case files directly to API
```

---

## Monthly Schedule

| Week of Month | Activity | Agent |
|--------------|----------|-------|
| Week 1 Monday | Upload + audit + CTO review | IT Admin + Auditor + CTO |
| Week 1 Wednesday | New employee onboarding test | New Employee |
| Week 2 Monday | Upload + audit | IT Admin + Auditor |
| Week 2 (random) | Attacker or chaos event | Attacker / Chaos |
| Week 3 Monday | Upload + audit | IT Admin + Auditor |
| Week 3 Wednesday | New employee onboarding test | New Employee |
| Week 4 Monday | Upload + audit | IT Admin + Auditor |
| Week 4 (random) | Attacker or chaos event | Attacker / Chaos |

---

## Phase 1 Upload Schedule (Core Tools Only)

During Phase 1, the IT Admin uploads 5 core tool exports per week:

| Time | File | Parser | Why Core |
|------|------|--------|---------|
| 09:00 | defender_devices.csv | defender_endpoint | Triggers AP-K12-001, AP-K12-002 |
| 09:05 | tenable_vulns.csv | tenable | Triggers AP-K12-003 |
| 09:10 | ad_computers.csv | active_directory | Triggers AP-K12-001, AP-K12-004 |
| 09:15 | ad_users.csv | active_directory | Identity layer |
| 09:20 | meraki_traffic.csv | cisco_meraki | Network edges for AP-K12-004 |

Total Phase 1 upload time: ~20 minutes

---

## Phase 2 Upload Schedule (Full Tool Stack)

During Phase 2, all 17 tools upload weekly. Uploads run sequentially with 30s gaps:

| Time | File | Parser |
|------|------|--------|
| 09:00 | defender_devices.csv | defender_endpoint |
| 09:02 | intune_devices.csv | intune |
| 09:04 | jamf_computers.csv | jamf |
| 09:06 | chrome_devices.csv | chrome_management |
| 09:08 | iot_devices.csv | panw_iot |
| 09:10 | aws_findings.json | aws_security_hub |
| 09:12 | tenable_vulns.csv | tenable |
| 09:14 | defender_vulns.csv | defender_vuln |
| 09:16 | defender_alerts.json | defender_alerts |
| 09:18 | sentinel_incidents.json | sentinel |
| 09:20 | ad_computers.csv | active_directory |
| 09:22 | ad_users.csv | active_directory |
| 09:24 | azure_ad_users.csv | azure_ad |
| 09:26 | google_logins.csv | google_workspace |
| 09:28 | win_events.csv | windows_event_logon |
| 09:30 | meraki_traffic.csv | cisco_meraki |
| 09:32 | fortigate_traffic.csv | fortigate |
| 09:34 | vpc_flow.csv | vpc_flow |
| 09:36 | defender_network.csv | defender_network |

Total Phase 2 upload time: ~40 minutes

---

## Annual Calendar

| Quarter | Focus | Milestone |
|---------|-------|-----------|
| Q3 2026 | Phase 1 build and run | 4 consecutive passing weeks |
| Q4 2026 | Phase 2 full coverage | 8 consecutive passing weeks |
| Q1 2027 | Phase 3 chaos + stress | 13 consecutive passing weeks |
| Q1 2027 | First real customer | AI tenant has 90-day proof of reliability |

---

## Special Events

### Quarterly Review (First Monday of each quarter)

Beyond the standard CTO monthly review, the quarterly review includes:
- Full trend analysis (risk score stability, asset count trends, parse error rate)
- Review of all P5 (UX) issues logged by CTO agent
- Chaos agent runs a comprehensive battery (all chaos scenarios in one week)
- Summary of all attacker agent scenarios that ran this quarter

### Version Update Protocol

When the PathDefend backend ships a new version:
1. Do NOT run the AI tenant for 24 hours after deployment
2. Run the full Phase 1 cycle manually (don't wait for Monday)
3. If auditor PASS → resume normal schedule
4. If auditor FAIL → regression identified, fix before real customers are affected

This is the key value: every deployment is automatically validated against the AI tenant before any real customer is impacted.

---

## Timing Notes

- All times are Mountain Time (Colorado, where LUSD is fictional-located)
- Monday morning timing mirrors when a real K-12 IT admin would run weekly reports (start of week, before the school day gets busy)
- The CTO review at 2:00pm mirrors when a real district leader would review reports (after morning school operations)
- New employee onboarding on Wednesday avoids the Monday chaos
