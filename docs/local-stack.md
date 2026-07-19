# Local Stack

The on-premise Docker Compose pipeline that runs inside a customer's environment. Collects, normalizes, pseudonymizes, and analyzes security data — uploading only anonymized intelligence to PathDefend Cloud.

> **Design authority:** `docs/PathDefend Local Stack Design.pdf` — read this before making architectural changes to the pipeline.

**Location:** `local_stack/`
**Language:** Python

---

## Core Principle

The Local Stack is **not** a one-way ETL pipeline. It is a **knowledge compiler**.

It has two independent goals that require different representations of the same network:
1. Build a customer-specific attack graph that can always be mapped back to real assets
2. Produce a privacy-preserving knowledge package safe to upload to PathDefend Cloud

> **Engineering Rule:** Every transformation must produce `Output + Lineage Metadata`. No transformation is allowed to destroy the ability to trace backwards until the Pattern Layer has been generated.

---

## The Five Layers

Data passes through five progressively abstract representations. Each layer (except the final Pattern layer) must preserve enough lineage to trace back to the original customer assets.

```
Layer 1 — Raw              vendor-native data, never modified, never uploaded
     ↓
Layer 2 — Canonical        unified schema, still has real hostnames/IPs
     ├──────────────────►  Customer UI (reversible — shows real asset names)
     ↓
Layer 3 — Pseudonymized    tokens replace identifiers, topology intact
     ↓
Layer 4 — Ontology         semantic types replace concrete assets (first lossy layer)
     ↓
Layer 5 — Pattern          compressed attack patterns, no customer data
     ↓
Knowledge Package          uploaded to cloud
```

### Layer 1 — Raw
- Vendor-native data stored exactly as received (JSONB)
- Never modified, never uploaded
- Sources: CrowdStrike, Qualys, Defender, Sentinel, ServiceNow, AWS, Azure, GCP, firewall exports, CSV

### Layer 2 — Canonical
- All vendors normalized into one internal schema
- **Still contains real customer identifiers** (hostname, IP, username) — this layer is NOT anonymous
- Normalization must **enrich**, never overwrite — `hostname` still exists alongside canonical fields
- Used for the customer-facing attack path visualization (reverse mapped from tokens)

### Layer 3 — Pseudonymized
- Customer identifiers replaced with stable tokens:
  - `DC-PALOALTO-01` → `PD_ASSET_8F4A1C`
  - `james.pan` → `PD_USER_34A11F`
- Topology is unchanged — only the names changed
- The `mapping_vault` table stores the reverse mapping — **never transmitted**

### Layer 4 — Ontology
- Concrete assets replaced with semantic types:
  - `DC-PALOALTO-01` → `Identity Provider`
  - `LAPTOP-MARY-HR` → `Employee Endpoint`
  - `vpn-west-02` → `Remote Access Gateway`
- **First stage that intentionally loses information**
- This abstraction is required for cross-tenant learning

### Layer 5 — Pattern
- Thousands of concrete paths compressed into reusable abstract patterns:
  ```
  Internet → VPN → Laptop A → Domain Controller → Student Records
  Internet → VPN → Laptop B → Domain Controller → Payroll
  →
  Remote Access → Employee Endpoint → Identity → Critical Business System  (AP-001)
  ```
- Patterns are organizational knowledge, not customer data
- Only patterns (not paths) are uploaded

---

## Lineage Model

Every object must carry references to its representation at every previous layer:

```
raw_asset_id
canonical_asset_id
pd_asset_id
ontology_node_id
pattern_id
```

This enables **reverse traversal**: given a `pattern_id` from the cloud, the Local Stack can expand it all the way back to real asset names for the customer dashboard.

> **Current status:** Lineage tracking is **not yet implemented** in the codebase. See `docs/roadmap.md`.

---

## Reverse Expansion (Planned)

The cloud sends pattern recommendations back to the Local Stack (e.g. "AP-001 is high risk"). The Local Stack expands:

```
AP-001
  → Ontology Path
  → PD Assets (via ontology_node_id)
  → Canonical Assets (via pd_asset_id)
  → Real Assets (via mapping_vault)
  → Customer Dashboard (shows: vpn-west-02 → Laptop-Mary → DC-PALOALTO-01 → SIS-Database)
```

The cloud never learns the real asset names. Only the Local Stack can reconstruct them.

---

## Separation of Responsibilities

**Local Stack owns:**
- Normalization, Pseudonymization, Mapping Vault
- Ontology Construction, Pattern Mining
- Reverse Expansion, Customer Visualization

**PathDefend Cloud owns:**
- Pattern aggregation, Cross-tenant learning, AI reasoning
- Global statistics, Recommendations

**Cloud never does:**
- De-anonymization, Asset lookup, Hostname/IP recovery

---

## Services

| Service | Always On | Port | Description |
|---------|-----------|------|-------------|
| `postgres` | ✓ | 5432 | Stores raw + canonical + vault data |
| `neo4j` | ✓ | 7474 (UI), 7687 (Bolt) | Local ontology graph |
| `collector` | ✓ | 8001 | FastAPI — receives raw ingest from security tools |
| `pipeline` | On-demand | — | Runs all processing stages sequentially |

```bash
# Start always-on services
docker compose up -d

# Run the full pipeline
docker compose --profile pipeline up pipeline
```

---

## Pipeline Stages

Stages run in strict order. Normalizer and Ontology Builder are **critical** — pipeline aborts on failure. Others log and continue.

```
normalizer → ontology → engine → miner → uploader
```

| Stage | File | Purpose |
|-------|------|---------|
| Normalizer | `normalizer/normalizer.py` + `pseudonymizer.py` | Vendor fields → canonical schema, HMAC pseudonymization |
| Ontology Builder | `ontology/main.py` | Canonical Postgres → Neo4j graph |
| Attack Path Engine | `engine/main.py` | Neo4j traversal → scored attack paths |
| Pattern Miner | `miner/main.py` | Paths → abstract patterns (AP-001, AP-002…) |
| Uploader | `uploader/main.py` | Assembles KnowledgePackage → POST to cloud |

---

## Key Files

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Service definitions, shared env |
| `.env.example` | Copy to `.env`, fill in secrets |
| `pipeline.py` | Orchestrator — calls each stage's `run()` in order |
| `shared/schema.py` | Pydantic models — defines the privacy contract |
| `collector/main.py` | Ingest API |
| `normalizer/normalizer.py` | Vendor-to-canonical conversion |
| `normalizer/pseudonymizer.py` | HMAC-SHA256 identity pseudonymization |
| `ontology/main.py` | Neo4j graph builder |
| `engine/main.py` | Attack path discovery + risk scoring |
| `miner/main.py` | Pattern mining |
| `uploader/main.py` | Cloud upload |

---

## Environment Variables

Copy `.env.example` to `.env` and fill in:

| Variable | Required | Description |
|----------|----------|-------------|
| `TENANT_SECRET` | ✓ | HMAC key for pseudonymization — **never change after first run** (it will invalidate the vault) |
| `PATHDEFEND_API_KEY` | ✓ | Cloud API key (`X-API-Key`) |
| `PATHDEFEND_TENANT_ID` | ✓ | Cloud tenant UUID |
| `CLOUD_URL` | | Default: `https://api.pathdefend.io` |
| `CUSTOMER_INDUSTRY` | | `healthcare \| finance \| manufacturing \| retail \| government \| technology` |
| `CUSTOMER_SIZE` | | `small \| medium \| large \| enterprise` |
| `MAX_HOPS` | | Default: `6` — max attack path depth in Neo4j |
| `MAX_PATHS` | | Default: `5000` — cap before mining step |
| `NEO4J_URI` | | Default: `bolt://neo4j:7687` |
| `NEO4J_USER` / `NEO4J_PASSWORD` | | Default: `neo4j` / `neo4j` |

---

## Pseudonymization

All asset identities are replaced with deterministic, non-reversible tokens before any data leaves the customer environment.

```python
PD_ID = "PD_ASSET_" + HMAC-SHA256(tenant_secret, raw_id)[:6].hex().upper()
# e.g. "finance-db-01" → "PD_ASSET_8F4A1C"
```

- **Deterministic:** same input always produces the same PD_ID
- **Non-reversible** without the `TENANT_SECRET`
- **Local vault:** `mapping_vault` table stores `PD_ID ↔ raw_id` — never transmitted

---

## Risk Scoring Formula

The engine scores each attack path 0–10:

```
score = (CVSS × 0.35) + (KEV_bonus × 0.25) + (alert_count × 0.20)
      + (hop_penalty × 0.10) + (criticality × 0.10)
```

---

## Supported Data Sources

### Assets
| Source | Notes |
|--------|-------|
| CrowdStrike Falcon | Dedicated normalizer |
| Microsoft Defender | Dedicated normalizer |
| CMDB / ServiceNow / Tanium | Generic fallback |

### Vulnerabilities
| Source | Notes |
|--------|-------|
| Qualys VMDR | Dedicated normalizer |
| Tenable.io / Nessus | Dedicated normalizer |
| Rapid7 InsightVM | Generic fallback |

### Alerts
| Source | Notes |
|--------|-------|
| Sentinel / Splunk / Cortex / Defender / CrowdStrike | Generic normalizer (MITRE regex extraction) |

### Connectivity
| Source | Notes |
|--------|-------|
| Firewall rules, network flows | Generic normalizer — detects edge type by port/protocol |

---

## Collector API

Ingest endpoint for all sources: `http://localhost:8001/api/v1/`

| Method | Path | Body |
|--------|------|------|
| POST | `/assets` | `{source, assets:[]}` |
| POST | `/vulnerabilities` | `{source, vulnerabilities:[]}` |
| POST | `/alerts` | `{source, alerts:[]}` |
| POST | `/connections` | `{source, connections:[]}` |
| POST | `/import` | CSV upload (`?data_type=assets&source=crowdstrike`) |
| GET | `/stats` | Row counts per table |
| GET | `/health` | Health check |

---

## Pydantic Contract (`shared/schema.py`)

Defines what can and cannot be uploaded. The `KnowledgePackage` model enforces the privacy boundary at the type level:

| Model | Contains PII? | Transmitted? |
|-------|--------------|-------------|
| `CanonicalAsset` | Yes (`raw_id`) | No |
| `OntologyNode` | No (only `pd_id`) | No (stays local) |
| `AttackPattern` | No | Yes |
| `KnowledgePackage` | No | Yes |

---

## Adding a New Normalizer

1. Add a source-specific function in `local_stack/normalizer/normalizer.py`
2. Register it in the `_ASSET_NORMALIZERS` or `_VULN_NORMALIZERS` dict
3. The rest of the pipeline picks it up automatically
