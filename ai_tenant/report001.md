# Attack Path Deep Dive: Unpatched SIS → Direct Database Dump

---

## Overview

| Attribute | Detail |
|---|---|
| **Path Name** | Unpatched SIS → Direct Database Dump |
| **Risk Score** | 7.5/10 |
| **Key Assets Involved** | `admin-portal.wusd.local`, `wusd-db01.wusd.local` |
| **Critical CVEs** | CVE-2024-1709 (CVSS 10.0), CVE-2024-21338 (CVSS 7.8) |
| **Regulatory Impact** | FERPA, COPPA — direct student PII exposure risk |
| **Data Source** | Qualys VM Scan — 2026-07-04 |

---

## Step-by-Step Attack Narrative

---

### Stage 1: External Reconnaissance on Internet-Facing Assets

**Goal**
Confirm the presence of an exploitable, internet-facing vulnerability before committing resources to the attack.

**Evidence**
- PathDefend identifies **25 internet-facing assets** in your environment (Qualys VM Scan, 2026-07-04)
- `admin-portal.wusd.local` is among those externally reachable assets
- CVE-2024-1709 (CVSS 10.0) is confirmed present on `admin-portal.wusd.local` per Qualys scan data

**Reasoning**
A CVSS 10.0 vulnerability on an internet-facing portal is discoverable through passive reconnaissance tools such as Shodan or Censys without any credentials or prior network access. Software version fingerprinting through HTTP response headers or login page characteristics can confirm exploitability before the attacker takes any active steps.

**Likely Adversary Action** *(ASSUMED — not directly observable in scan data)*
The attacker uses automated scanning tools to identify the portal's software stack and version. Upon confirming an unpatched ConnectWise ScreenConnect instance, they retrieve publicly available exploit code — PoC tooling for CVE-2024-1709 has been publicly documented since February 2024.

**Business Impact**
At this stage, the attacker has gained target intelligence at **no cost and no risk of detection**. Your organization has no visibility into passive reconnaissance activity.

**Recommended Verification**
Query your Meraki network traffic logs for unusual inbound scanning patterns against `admin-portal.wusd.local` — specifically repeated requests to `/SetupWizard.aspx` or version-fingerprinting HTTP probes.

---

### Stage 2: Authentication Bypass on the Admin Portal (CVE-2024-1709)

**Goal**
Gain authenticated administrative access to the SIS portal without possessing any legitimate credentials.

**Evidence**
- CVE-2024-1709, CVSS **10.0**, confirmed on `admin-portal.wusd.local` (Qualys VM Scan, 2026-07-04)
- This CVE is a documented authentication bypass in ConnectWise ScreenConnect's setup wizard endpoint
- The asset is internet-facing — no network-layer barrier exists between the attacker and this vulnerability

**Reasoning**
CVE-2024-1709 allows an unauthenticated remote attacker to re-invoke the ScreenConnect setup wizard via a crafted HTTP request to `/SetupWizard.aspx`. This enables creation of a new administrative account with no prior credentials required. Because the asset is internet-facing, exploitation requires no foothold inside your network — it is executable from any external location. The vulnerability carries a CVSS score of 10.0, reflecting maximum severity across all scoring dimensions: network-adjacent, no authentication, no user interaction, full impact across confidentiality, integrity, and availability.

**Likely Adversary Action** *(ASSUMED — post-exploitation behavior not visible in scan data)*
The attacker sends a crafted HTTP POST request to the setup wizard endpoint, creates a new administrative user account, and authenticates to the portal. The entire sequence may take under five minutes using available public tooling. From the platform's perspective, this session appears as a legitimate administrator login.

**Business Impact**
If this stage succeeds, the attacker holds **administrative credentials to your remote management platform** — a trusted, authenticated session that is structurally difficult to distinguish from legitimate IT activity. Defensive tools that rely on behavioral baselines for legitimate