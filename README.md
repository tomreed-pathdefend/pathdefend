# PathDefend

**The cybersecurity attack path platform built specifically for K-12 school districts.**

PathDefend helps school districts visualize exactly how an attacker moves through their network — from a student Chromebook to the FERPA student records database — using data from the security tools they already have. No new agents. No cloud scanner. Just upload exports from your existing tools and PathDefend stitches them into a single attack graph.

---

## Why K-12?

K-12 districts are one of the most targeted sectors in cybersecurity — and the least equipped to defend themselves. A real K-12 attack crosses tool boundaries: Google MDM → Microsoft Defender → FortiGate → Active Directory → PowerSchool SIS. No single vendor sees the full chain.

PathDefend is built specifically for this problem:
- Pre-built attack path templates based on real K-12 breaches (including the December 2024 PowerSchool incident)
- Reporting designed for superintendents and school boards, not just security teams
- Grant alignment built in (SLCGP, E-Rate)
- No per-endpoint agents required — works with existing tool exports

---

## How It Works

```
Upload CSV/JSON exports from your existing tools
        ↓
41 parsers normalize data into a unified graph
        ↓
Neo4j attack graph — assets, vulnerabilities, network edges
        ↓
K-12 attack path templates fire automatically
        ↓
Risk score + prioritized remediation for your board report
```

Districts upload exports from tools like Microsoft Defender, Tenable, FortiGate, Active Directory, Google Workspace, Okta, and 35+ others. PathDefend parses them, builds a cross-vendor attack graph, and immediately shows which attack paths are active in the district.

---

## Features

- **41 parsers** across 18 vendors — auto-detected on upload
- **10 K-12 attack path templates** — including PowerSchool-style SIS breach, ransomware via vendor VPN, student device lateral movement
- **Daily snapshots** — track attack path count and risk score over time
- **Recalculate** — re-run attack path detection on any historical date without re-uploading
- **Risk scoring** — CVSS-weighted score with EPSS and CISA KEV enrichment
- **Multi-tenant** — each district is fully isolated
- **Role-based access** — IT Admin and CTO roles with invitation flow
- **Board-ready dashboard** — plain-English summaries, trend charts, remediation guidance

---

## Supported Integrations

### Endpoint & Asset Management
| Parser | Slug |
|--------|------|
| Microsoft Defender for Endpoint | `defender_endpoint` |
| CrowdStrike Falcon | `crowdstrike` |
| SentinelOne | `sentinelone` |
| Carbon Black | `carbon_black` |
| Sophos Intercept X | `sophos` |
| Palo Alto Cortex XDR | `cortex_xdr` |
| Microsoft Intune | `intune` |
| Jamf Pro | `jamf` |
| Google Chrome Management | `chrome_management` |
| Palo Alto IoT Security | `panw_iot` |
| Prisma Cloud | `prisma_cloud` |
| AWS Security Hub | `aws_security_hub` |

### Vulnerability Scanners
| Parser | Slug |
|--------|------|
| Tenable Nessus / Tenable.io | `tenable` |
| Qualys VMDR | `qualys` |
| Rapid7 InsightVM | `rapid7` |
| Microsoft Defender Vulnerability Management | `defender_vuln` |

### SIEM & Alerts
| Parser | Slug |
|--------|------|
| Microsoft Sentinel | `sentinel` |
| Splunk | `splunk` |
| Microsoft Defender Alerts | `defender_alerts` |
| CrowdStrike Detections | `crowdstrike_detections` |
| Palo Alto Cortex XDR Alerts | `cortex_xdr_alerts` |

### Identity & Access
| Parser | Slug |
|--------|------|
| Active Directory (AD DS) | `active_directory` |
| Azure Active Directory | `azure_ad` |
| Okta | `okta` |
| Google Workspace | `google_workspace` |
| Cisco ISE | `cisco_ise` |

### Network & Firewall
| Parser | Slug |
|--------|------|
| FortiGate | `fortigate` |
| FortiGate Policy | `fortigate_policy` |
| Palo Alto Networks (Panorama) | `panorama` |
| Palo Alto Policy | `palo_alto_policy` |
| Cisco Meraki | `cisco_meraki` |
| Cisco ACL | `cisco_acl` |
| SonicWall | `sonicwall` |
| Ubiquiti UniFi | `ubiquiti_unifi` |
| AWS VPC Flow Logs | `vpc_flow` |
| Azure NSG Flow Logs | `azure_nsg_flow` |
| GCP VPC Flow Logs | `gcp_vpc_flow` |
| Windows Security Event Log (Logon) | `windows_event_logon` |
| Okta System Log | `okta_syslog` |
| Carbon Black Network | `carbon_black_network` |
| CrowdStrike Network | `crowdstrike_network` |
| Defender Network | `defender_network` |
| Cortex XDR Network | `cortex_xdr_network` |
| SentinelOne Network | `sentinelone_network` |

---

## K-12 Attack Path Templates

| ID | Name | Severity |
|----|------|----------|
| AP-K12-001 | Staff Phishing → AD → FERPA Data Breach | Critical |
| AP-K12-002 | Vendor VPN → Ransomware / PowerSchool SIS | Critical |
| AP-K12-003 | Unpatched SIS Server → Direct Database Compromise | Critical |
| AP-K12-004 | Student Device → Internal Pivot | High |
| AP-K12-005 | Kerberoasting → Domain Admin → High-Value Server | Critical |
| AP-K12-006 | Internet-Facing RDP → Ransomware Staging | Critical |
| AP-K12-007 | Compromised Staff SSO → Cloud Data Exfil | High |
| AP-K12-008 | Flat Network → Lateral Movement to SIS | High |
| AP-K12-009 | Unmanaged IoT Device → Internal Network Access | Medium |
| AP-K12-010 | Legacy Protocol Exposure (SMBv1/NTLMv1) | High |

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    Frontend (Next.js)                │
│         app.pathdefend.com  —  AWS ECS Fargate       │
└────────────────────────┬────────────────────────────┘
                         │ HTTPS
┌────────────────────────▼────────────────────────────┐
│                  Backend API (FastAPI)               │
│         api.pathdefend.com  —  AWS ECS Fargate       │
│                                                     │
│  /scans/upload → Parser → Neo4j + PostgreSQL        │
│  /attack-paths → K-12 inference + graph traversal  │
│  /snapshots    → Daily risk snapshots               │
└──────────┬───────────────────────┬──────────────────┘
           │                       │
┌──────────▼──────┐    ┌───────────▼───────────┐
│  PostgreSQL 16  │    │   Neo4j (Graph DB)     │
│  (RDS)          │    │   Asset nodes          │
│  Scan records   │    │   CAN_REACH edges      │
│  Snapshots      │    │   Attack path queries  │
│  Users/tenants  │    └───────────────────────┘
└─────────────────┘
```

**Stack:**
- **Backend:** FastAPI + SQLAlchemy + Neo4j (Python 3.12)
- **Frontend:** Next.js 14 App Router + Tailwind CSS (TypeScript)
- **Database:** RDS PostgreSQL 16 + Neo4j
- **Auth:** AWS Cognito
- **Queue:** SQS → Scan Worker Lambda (Docker)
- **Infrastructure:** AWS CDK v2, region `us-west-2`
- **Hosting:** AWS ECS Fargate behind ALB (HTTPS)

---

## Repository Structure

```
pathdefend/
├── backend/              FastAPI service
│   ├── app/
│   │   ├── api/          REST endpoints
│   │   ├── models/       SQLAlchemy models
│   │   ├── parsers/      41 security tool parsers
│   │   └── utils/        Attack path engine, enrichment, graph
├── frontend/             Next.js dashboard
│   ├── app/              Pages (dashboard, scans, attack-paths, etc.)
│   ├── components/       Reusable UI components
│   └── lib/              API client, auth helpers
├── infrastructure/       AWS CDK v2 — 6 stacks
├── lambda/               Scan worker, Cognito triggers
├── ai_tenant/            Synthetic K-12 district validator
├── docs/                 Architecture, API, parsers, roadmap
└── local_stack/          On-premise Docker pipeline (Phase 3)
```

---

## Getting Started

### Backend
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head && python -m app.seed
uvicorn app.main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev    # http://localhost:3000
```

### Infrastructure (AWS CDK)
```bash
cd infrastructure
source .venv/bin/activate
cdk synth && cdk deploy --all
```

---

## Documentation

| Doc | Contents |
|-----|----------|
| [`docs/architecture.md`](docs/architecture.md) | System diagram, stack overview, data flows |
| [`docs/backend.md`](docs/backend.md) | FastAPI setup, models, auth, migrations |
| [`docs/frontend.md`](docs/frontend.md) | Pages, components, design system |
| [`docs/api.md`](docs/api.md) | All API endpoints |
| [`docs/parsers.md`](docs/parsers.md) | All 41 parsers — slugs, formats, field maps |
| [`docs/attack-path-templates.md`](docs/attack-path-templates.md) | All 10 K-12 attack path templates |
| [`docs/infrastructure.md`](docs/infrastructure.md) | CDK stacks, Lambda functions |
| [`docs/roadmap.md`](docs/roadmap.md) | Phase 2/3 plans |

---

## AI Tenant — Continuous Validation

PathDefend includes a synthetic K-12 school district (**Lakewood Unified School District**) that runs as a real tenant, operated by AI agents. It uploads realistic scan data daily and validates that all 4 critical K-12 attack paths fire correctly on every run.

A **13-consecutive-PASS streak** is the gate to accepting paid customers.

```bash
cd ai_tenant
python -m src.runner advance 1 --tenant lakewood   # daily upload
python -m src.runner status --all                   # check streak
```

---

## License

Proprietary. All rights reserved.

---

*Built for the 13,000+ K-12 school districts in the United States.*
