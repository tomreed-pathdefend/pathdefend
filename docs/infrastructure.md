# Infrastructure

**Location:** `infrastructure/`
**Tool:** AWS CDK v2 (Python)
**Region:** `us-west-2`
**Account:** `419869272877`

---

## Setup

```bash
cd infrastructure
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cdk synth          # synthesize CloudFormation (good sanity check)
cdk diff           # compare against deployed stacks
cdk deploy --all   # deploy everything in dependency order
```

Deploy a single stack:
```bash
cdk deploy PathDefendCompute
```

---

## Stack Reference

### `PathDefendNetworking`

File: `infrastructure/networking_stack.py`

| Resource | Config |
|----------|--------|
| VPC | 2 AZs, 1 NAT gateway |
| Public subnets | `/24` — ALB |
| Private subnets | `/24` — ECS, Neo4j, Lambda (NAT egress) |
| Isolated subnets | `/24` — RDS (no internet) |
| ALB SG | Inbound 80, 443 from 0.0.0.0/0 |
| Backend SG | Inbound 8000 from ALB SG only |
| RDS SG | Inbound 5432 from Backend SG only |
| Neo4j SG | Inbound 7687+7474 from Backend SG only |

---

### `PathDefendData`

File: `infrastructure/data_stack.py`

**RDS PostgreSQL 16**
| Setting | Value |
|---------|-------|
| Instance type | `t3.micro` |
| Storage | 20GB (auto-scale to 100GB) |
| Subnet | Isolated |
| Credentials | Auto-generated in Secrets Manager (`pathdefend_admin`) |
| Backup retention | 7 days |
| Multi-AZ | No |
| Deletion protection | No (set to `True` for production) |

**Neo4j EC2**
| Setting | Value |
|---------|-------|
| Instance type | `t3.medium` |
| AMI | Ubuntu 22.04 (SSM latest) |
| Storage | 50GB EBS |
| Subnet | Private with egress |
| Neo4j edition | Community Edition |
| Install method | User data script (apt) |
| Password stored | Secrets Manager: `pathdefend/neo4j-password` |

Neo4j user data installs the package, sets the initial password, enables remote connections (`server.default_listen_address=0.0.0.0`), and starts the service.

---

### `PathDefendAuth`

File: `infrastructure/auth_stack.py`

**Cognito User Pool** (`pathdefend-users`)

| Setting | Value |
|---------|-------|
| Sign-in | Email only |
| Email verification | Auto |
| Password policy | 12+ chars, upper + lower + digit + symbol |
| MFA | Optional TOTP (no SMS) |
| Account recovery | Email only |
| Custom attributes | `tenant_id` (immutable), `role`, `company_name` |

**Lambda Triggers**
| Trigger | Function | Purpose |
|---------|----------|---------|
| Pre Sign-up | `pathdefend-pre-signup` | Blocks personal email domains |
| Post Confirmation | `pathdefend-post-confirmation` | Provisions tenant after email verify |

**App Client** (`pathdefend-web-client`)
| Setting | Value |
|---------|-------|
| Auth flows | `USER_PASSWORD`, `USER_SRP` |
| OAuth grant | Authorization code |
| Access token | 1 hour |
| Refresh token | 30 days |

**Hosted UI domain:** `pathdefend-auth.auth.us-west-2.amazoncognito.com`

**Resource Server scopes:** `read`, `write`, `admin`

---

### `PathDefendQueue`

File: `infrastructure/queue_stack.py`

**SQS Queue** (`pathdefend-scan-jobs`)
| Setting | Value |
|---------|-------|
| Visibility timeout | 360s |
| DLQ | `pathdefend-scan-jobs-dlq`, 14-day retention, 3 retries |

**Scan Worker Lambda** (`pathdefend-scan-worker`)
| Setting | Value |
|---------|-------|
| Runtime | Docker image from `lambda/scan_worker/` |
| Platform | `linux/amd64` |
| Memory | 512MB |
| Timeout | 300s |
| VPC | Private with egress subnet |
| Trigger | SQS, batch size 1, max 5 concurrent |
| Env vars | `DB_SECRET_ARN`, `NEO4J_URI`, `NEO4J_SECRET_ARN` |
| Logs | `/pathdefend/scan-worker`, 1 month retention |

Lambda has IAM grants to read both DB and Neo4j secrets from Secrets Manager.

---

### `PathDefendCompute`

File: `infrastructure/compute_stack.py`

**ECS Cluster:** `pathdefend` (container insights enabled)

**Backend Fargate Service** (`pathdefend-backend`)
| Setting | Value |
|---------|-------|
| CPU / Memory | 512 / 1024MB |
| Desired count | 1 (no auto-scaling configured) |
| Container port | 8000 |
| ALB listener | Port 80 |
| Health check | `GET /health` → 200 |
| Circuit breaker | Enabled with rollback |
| Logs | `/pathdefend/backend`, 1 month retention |

**Task Role Permissions:**
- Read DB secret + Neo4j secret (Secrets Manager)
- `cognito-idp:AdminGetUser`, `ListUsers`, `AdminUpdateUserAttributes`
- `sqs:SendMessage` on scan jobs queue
- `AmazonSSMReadOnlyAccess`

**Environment injected into container:**
```
ENVIRONMENT            = production
COGNITO_REGION         = us-west-2
COGNITO_USER_POOL_ID   = us-west-2_l5TUKDy6P
COGNITO_CLIENT_ID      = 6i8586pad0o5p8f6vkdrt18m0j
AGENT_API_KEYS         = e7e0a60428d45b71...  ← hardcoded (see security.md)
NEO4J_URI              = bolt://ip-10-0-2-14.us-west-2.compute.internal:7687
SQS_QUEUE_URL          = <queue url>
PROVISION_SECRET       = pd-prov-9f3a2b1c8e7d4f6a  ← hardcoded (see security.md)
```

**Secrets injected from Secrets Manager:**
```
DB_SECRET_HOST, DB_SECRET_PORT, DB_SECRET_USERNAME,
DB_SECRET_PASSWORD, DB_SECRET_DBNAME, NEO4J_PASSWORD
```

---

### `PathDefendFrontend`

File: `infrastructure/frontend_stack.py`

**ECS Cluster:** `pathdefend-frontend` (separate cluster for isolation)

**Frontend Fargate Service** (`pathdefend-frontend`)
| Setting | Value |
|---------|-------|
| CPU / Memory | 512 / 1024MB |
| Desired count | 1 (no auto-scaling configured) |
| Container port | 3000 |
| ALB listener | Port 80 |
| Health check | `GET /` → 200–399 |
| Circuit breaker | Enabled with rollback |
| Logs | `/pathdefend/frontend`, 1 month retention |

`NEXT_PUBLIC_*` vars baked into the image at build time via Docker `--build-arg`. Changing them requires a full image rebuild and redeploy.

---

## Lambda Functions

**Location:** `lambda/`

### `pre_signup/handler.py`

| Setting | Value |
|---------|-------|
| Runtime | Python 3.12 (zip) |
| Timeout | 5s |
| Trigger | Cognito Pre Sign-up |
| Env vars | None |

Blocks ~20 personal email domains. Raises `Exception` on match — Cognito surfaces the message to the user.

### `post_confirmation/handler.py`

| Setting | Value |
|---------|-------|
| Runtime | Python 3.12 (zip) |
| Timeout | 30s |
| Trigger | Cognito Post Confirmation (`PostConfirmation_ConfirmSignUp` only) |
| Env vars | `BACKEND_URL`, `PROVISION_SECRET` |
| Dependencies | stdlib only (`urllib.request`) |

Calls `POST /api/v1/auth/provision` with `X-Provision-Secret` header. Falls back to deriving company name from email domain if `custom:company_name` is empty.

### `scan_worker/handler.py`

| Setting | Value |
|---------|-------|
| Runtime | Docker (Python 3.12) |
| Timeout | 300s, 512MB |
| Trigger | SQS batch size 1, max 5 concurrent |
| Dependencies | `psycopg2-binary`, `boto3`, `neo4j` |

**Execution flow:**
1. Fetch DB + Neo4j credentials from Secrets Manager
2. `UPDATE scans SET status='running'`
3. `_simulate_scan(provider)` — randomized asset counts, vulns, attack paths (not a real cloud scanner)
4. `_build_graph()` — synthetic attack graph from scan results
5. `_seed_neo4j()` — write nodes + edges (idempotent: clears existing scan data first)
6. `UPDATE scans SET status='completed', result_summary=...`
7. Neo4j failure is **non-fatal** — RDS result still saved

**Graph edge types written:** `CAN_REACH`, `HAS_ROLE`, `TRIGGERS`

---

## Hardcoded Values in CDK (`app.py`)

These should be moved to SSM Parameter Store or Secrets Manager before production hardening:

```python
COGNITO_USER_POOL_ID = "us-west-2_l5TUKDy6P"
COGNITO_CLIENT_ID    = "6i8586pad0o5p8f6vkdrt18m0j"
BACKEND_URL          = "http://PathDe-Backe-QbNYUgsEshAR-1353022233.us-west-2.elb.amazonaws.com"
PROVISION_SECRET     = "pd-prov-9f3a2b1c8e7d4f6a"
neo4j_uri            = "ip-10-0-2-14.us-west-2.compute.internal"
```

See [security.md](security.md) for the full list of concerns.
