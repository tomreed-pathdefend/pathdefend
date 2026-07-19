# INFRA Team Memory

Persistent notes across sessions. Append discoveries here — do not duplicate what's in `docs/infrastructure.md`.

---

## Deployed State (as of project handoff)

- **Region:** `us-west-2`, **Account:** `419869272877`
- **Cognito Pool:** `us-west-2_l5TUKDy6P`, **Client ID:** `6i8586pad0o5p8f6vkdrt18m0j`
- **Backend ELB:** `http://PathDe-Backe-QbNYUgsEshAR-1353022233.us-west-2.elb.amazonaws.com`
- **Neo4j internal IP:** `ip-10-0-2-14.us-west-2.compute.internal`
- **Neo4j password:** `PathDefend!` — stored in Secrets Manager at `pathdefend/neo4j-password`
- **RDS credentials:** Auto-generated in Secrets Manager under `pathdefend_admin`

## Stack Dependency Order

Must deploy in this order (CDK handles automatically with `cdk deploy --all`, but matters for targeted deploys):
```
PathDefendNetworking → PathDefendData → PathDefendAuth → PathDefendQueue → PathDefendCompute → PathDefendFrontend
```

## Hardcoded Secrets (Top Priority to Fix)

All of these are in `infrastructure/app.py` or `infrastructure/compute_stack.py`:

| Secret | Current Location | Target |
|--------|-----------------|--------|
| Agent API key | `compute_stack.py:108` env block | SSM Parameter Store |
| Provision secret | `app.py:19` + `compute_stack.py` env block | SSM Parameter Store |
| Neo4j password | `data_stack.py:53` + user data script | Generated Secrets Manager secret |
| Cognito pool/client IDs | `app.py:16-17` | SSM Parameter Store (low priority — public values) |
| Neo4j internal IP | `app.py:29, 39` | SSM Parameter Store or service discovery |

When moving a secret: update the CDK stack to pull from SSM/Secrets Manager AND update the ECS task definition to inject it. Both changes must happen in the same deployment.

## Scan Worker / Upload Pipeline

- PathDefend is **file-upload based only** — no cloud scanner, no direct API polling of AWS/Azure/GCP.
- Customers export from their existing tools (Defender, Tenable, AD, etc.) and upload CSVs/JSON.
- `lambda/scan_worker/handler.py` processes uploaded files via SQS trigger: parse → Neo4j → inference.
- Neo4j failure in the scan worker is **non-fatal** — RDS result_summary is still written even if graph seeding fails.

## ECS Services

- Both services run `desired_count=1` — no auto-scaling configured.
- Both have deployment circuit breakers with rollback enabled.
- Backend health check: `GET /health` → 200.
- Frontend health check: `GET /` → 200–399.
- `NEXT_PUBLIC_*` env vars are baked into the frontend Docker image at build time via `--build-arg`. Changing them requires a full image rebuild and redeploy.

## CDK Rules

- Never run `cdk deploy` autonomously — always run `cdk diff` first and surface it to the user.
- `infrastructure_stack.py` is empty boilerplate — unused, never referenced in `app.py`.
- `RemovalPolicy.DESTROY` on RDS and Cognito is a known production risk — flag before touching these settings.

## Decisions Made

<!-- Append here as decisions are made during implementation -->
