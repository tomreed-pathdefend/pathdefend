# PathDefend Local Knowledge Extraction Stack

## Architecture Design Specification v1.0

**Author:** PathDefend Engineering

### Purpose

This document defines the software architecture for the PathDefend Local Stack.

The Local Stack runs entirely inside a customer's environment and is responsible for:

1. Ingesting security and inventory data
2. Normalizing heterogeneous schemas
3. Constructing ontology graphs
4. Extracting attack path knowledge
5. Pseudonymizing customer identities
6. Generating knowledge packages
7. Uploading anonymized intelligence to PathDefend Cloud

PathDefend Cloud must never require access to customer raw assets, hostnames, users, IP addresses, or internal application names.

---

## 1. Design Principles

### Principle 1: Knowledge, Not Data

PathDefend **collects:**
- Attack path patterns
- Ontology structures
- Security technologies
- CVEs
- MITRE techniques
- Derived context features

PathDefend does **NOT collect:**
- Hostnames
- IP addresses
- Usernames
- Email addresses
- Internal project names
- Customer-specific asset identifiers

### Principle 2: Customer-Controlled Identity

Identity resolution remains inside customer environment.

Only customer systems can map:

```
PD_ASSET_A12B34
```

back to:

```
finance-db-01
```

### Principle 3: Continuous Learning

Every daily run produces:

```
New patterns
Updated frequencies
New vulnerabilities
New attack observations
```

which contribute to PathDefend Knowledge Base.

---

## 2. High-Level Architecture

```
+--------------------------+
| Customer Security Tools  |
+--------------------------+
            |
            v
+--------------------------+
| PathDefend Local API     |
+--------------------------+
            |
            v
+--------------------------+
| Ingestion Layer          |
+--------------------------+
            |
            v
+--------------------------+
| Schema Normalization     |
+--------------------------+
            |
            v
+--------------------------+
| Ontology Builder         |
+--------------------------+
            |
            v
+--------------------------+
| Attack Path Engine       |
+--------------------------+
            |
            v
+--------------------------+
| Pattern Miner            |
+--------------------------+
            |
     +------+------+
     |             |
     v             v
+----------+  +------------------+
| Mapping  |  | Knowledge Package|
|  Vault   |  +------------------+
+----------+          |
                      v
              +------------------+
              | PathDefend Cloud |
              +------------------+
```

---

## 3. Deployment Model

### Option A — Docker Compose

Suitable for: SMB, Mid-market

Components:
```
collector
normalizer
ontology
path-engine
pattern-miner
uploader
postgres
```

### Option B — Kubernetes

Suitable for: Enterprise, Government, Healthcare

Namespace: `pathdefend-local`

Pods:
```
collector
normalizer
ontology
attack-path
miner
uploader
vault
postgres
redis
```

---

## 4. Data Ingestion Layer

### Supported Sources

**Asset Inventory**
```
CMDB
ServiceNow
Defender
CrowdStrike
Tanium
```

**Vulnerabilities**
```
Qualys
Tenable
Rapid7
Nessus
```

**Alerts**
```
Defender
Cortex
CrowdStrike
Sentinel
Splunk
```

**Identity**
```
Active Directory
Entra ID
Okta
```

**Connectivity**
```
Firewall Rules
Network Flows
Security Policies
```

### Input Methods

**CSV**
```
/assets
/vulns
/alerts
/flows
```

**REST API**
```
POST /api/v1/assets
POST /api/v1/vulnerabilities
POST /api/v1/alerts
POST /api/v1/connections
```

**Batch Upload**
```
POST /api/v1/import
```

---

## 5. Schema Normalization Layer

**Purpose:** Convert vendor-specific fields into PathDefend Canonical Schema.

**Example:**

Input:
```json
{
  "device_name": "WIN123",
  "os": "Windows 11"
}
```

becomes:
```json
{
  "asset_type": "Endpoint",
  "platform": "Windows"
}
```

---

## 6. Identity Pseudonymization Layer

Generate deterministic IDs.

**Algorithm:**
```
HMAC-SHA256(
    asset_identifier,
    tenant_secret
)
```

**Output:**
```
PD_ASSET_8F4A1C
```

---

## 7. Local Mapping Vault

**Purpose:** Store reversible mappings.

**Example:**
```
PD_ASSET_8F4A1C
    ↔
finance-db-01
```

**Requirements:**
- Encrypted storage
- Local only
- Never transmitted

**Storage:** Postgres or SQLite

---

## 8. Ontology Builder

### Node Classes
```
Internet
Endpoint
Server
Application
Database
Identity
Cloud
OT
Container
Kubernetes
```

### Edge Classes
```
RDP
SMB
SSH
LDAP
Kerberos
HTTPS
SQL
Trust
```

### Output

Ontology Graph:
```
Node Count
Edge Count
Connectivity Matrix
```

---

## 9. Attack Path Engine

**Purpose:** Generate attack paths from ontology graph.

**Inputs:**
```
Ontology
Exposure
CVEs
Alerts
Trust Relationships
```

**Outputs:**
```
Attack Paths
Risk Scores
Entry Points
Critical Assets
```

---

## 10. Pattern Mining Engine

Collapse repeated paths.

**Example:**

```
5000 paths
```

becomes:

```
Pattern AP-001
Pattern AP-002
Pattern AP-003
```

**Store:**
```
Frequency
Risk
Technology Stack
MITRE Mapping
```

---

## 11. Alert Semantic Layer

**Keep:**
```
MITRE Techniques
Alert Category
Severity
Confidence
```

**Examples:** `T1003`, `T1021`, `T1550`

**Remove:**
```
Hostname
User
IP
```

---

## 12. Vulnerability Semantic Layer

**Keep:**
```
CVE
CVSS
Exploitability
KEV
```

**Examples:** `CVE-2026-12345`, `CVSS 9.8`

---

## 13. Knowledge Package Generator

**Generate:**
```json
{
  "ontology_patterns": [],
  "attack_patterns": [],
  "mitre_techniques": [],
  "cves": [],
  "technology_stack": [],
  "risk_features": [],
  "derived_context": []
}
```

---

## 14. Uploader

**Transport:**
```
HTTPS
mTLS
```

**Upload frequency:**
```
Daily
Hourly (optional)
```

---

## 15. PathDefend Cloud Receives

**Allowed:**
```
Ontology
Patterns
CVEs
MITRE
Technologies
Risk Scores
Derived Features
```

**Forbidden:**
```
Hostname
IP
User
Email
Asset Mapping
Customer Application Names
```

---

## 16. Future Roadmap

### v2
Graph Neural Networks
```
Pattern Embeddings
Graph Similarity
Cross-Tenant Clustering
```

### v3
Remediation Learning
```
Pattern
→ Mitigation
→ Outcome
```

### v4
PathDefend Copilot — Natural language interface over:
```
Global Pattern Corpus
Industry Benchmarks
Attack Path Encyclopedia
Remediation Intelligence
```

---

## Success Metric

A customer with:
```
100,000 assets
10,000,000 edges
```

should be transformed into:
```
~1,000 ontology nodes
~100,000 ontology edges
~500 attack patterns
```

while exposing **zero** customer-identifying information to PathDefend Cloud.
