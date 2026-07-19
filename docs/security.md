# Security

Known security concerns, hardened configurations, and items requiring attention before production use.

---

## Current Issues

### High Severity

| Issue | Location | Notes |
|-------|----------|-------|
| Agent API key hardcoded in source | `infrastructure/compute_stack.py:108` | Move to SSM Parameter Store |
| Neo4j password hardcoded (`PathDefend!`) | `infrastructure/data_stack.py:53` | Move to a generated Secrets Manager secret |
| Provision secret hardcoded in `app.py` | `infrastructure/app.py:19` | Move to SSM Parameter Store |
| No HTTPS on backend ALB | `infrastructure/compute_stack.py` | Port 80 only — add ACM cert + HTTPS listener |
| No HTTPS on frontend ALB | `infrastructure/frontend_stack.py` | Port 80 only — add ACM cert + HTTPS listener |

### Medium Severity

| Issue | Location | Notes |
|-------|----------|-------|
| Cognito Pool ID + Client ID hardcoded | `infrastructure/app.py:16-17` | Low risk (public values), but bad practice |
| Neo4j internal IP hardcoded | `infrastructure/app.py:29,39` | Should be resolved via service discovery or SSM |
| `NEXT_PUBLIC_*` vars baked into Docker image | `infrastructure/frontend_stack.py:41-45` | Changing auth config requires full image rebuild |
| JWKS cached forever in memory | `backend/app/core/auth.py` | No TTL — Cognito key rotation requires backend restart |
| `RDS deletion_protection = False` | `infrastructure/data_stack.py:33` | Will silently delete data on `cdk destroy` |
| `RemovalPolicy.DESTROY` on RDS + Cognito | `infrastructure/data_stack.py:34`, `auth_stack.py:58` | Unsafe for production |

---

## Secrets Inventory

| Secret | Current Location | Should Be |
|--------|-----------------|-----------|
| RDS credentials | Secrets Manager (auto-generated) | ✓ Correct |
| Neo4j password | Hardcoded `PathDefend!` in CDK + user data | Secrets Manager (generated) |
| Agent API keys | Hardcoded in `compute_stack.py` env block | SSM Parameter Store or Secrets Manager |
| Provision secret | Hardcoded in `app.py` + `compute_stack.py` | SSM Parameter Store |

---

## Auth Security Model

### Cognito User Pool

- Password: 12+ chars, upper + lower + digit + symbol
- MFA: Optional TOTP (SMS disabled)
- Personal email domains blocked at Pre Sign-up Lambda
- Account recovery: email only

### JWT Validation

- Algorithm: RS256 (asymmetric — private key never leaves Cognito)
- JWKS fetched from Cognito on first request, cached in-memory
- Token types accepted: `id` and `access`
- Expiry checked on every request
- `custom:tenant_id` extracted from ID token to scope all queries

**Gap:** JWKS cache has no TTL. If Cognito rotates keys, the backend will reject valid tokens until restarted.

### API Key Auth (Agent)

- Keys validated against `AGENT_API_KEYS` env var (comma-separated)
- No expiry, no rotation mechanism currently
- Single key visible in CDK source — should be rotated and moved to Secrets Manager

### Provision Secret

- Shared secret between Post Confirmation Lambda and backend
- Transmitted as `X-Provision-Secret` header over HTTP (no TLS currently)
- Should be rotated and transmitted over HTTPS

---

## Production Hardening Checklist

### Infrastructure
- [ ] Move all hardcoded secrets to SSM Parameter Store / Secrets Manager
- [ ] Add ACM certificates and HTTPS (443) listeners to both ALBs
- [ ] Redirect HTTP → HTTPS on both ALBs
- [ ] Set `deletion_protection=True` on RDS
- [ ] Set `RemovalPolicy.RETAIN` on RDS and Cognito User Pool
- [ ] Generate Neo4j password as a Secrets Manager secret (not hardcoded)
- [ ] Rotate agent API keys and store in Secrets Manager
- [ ] Enable RDS Multi-AZ for high availability
- [ ] Configure ECS auto-scaling policies (CPU/memory based)
- [ ] Set `desired_count` ≥ 2 for both services

### Backend
- [ ] Add TTL to JWKS cache (`backend/app/core/auth.py`)
- [ ] Add rate limiting to public endpoints (register, provision)
- [ ] Enable CloudTrail for audit logging
- [ ] Add WAF to ALBs

### Frontend
- [ ] Wire `/verify` page (email confirmation after registration)
- [ ] Refresh token silently before expiry (Amplify `fetchAuthSession` on page load)
- [ ] Remove direct localStorage access in auth guard — use Amplify session check

