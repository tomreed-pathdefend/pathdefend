# API Reference

---

## User API — `/api/v1/`

**Auth:** `Authorization: Bearer <cognito_id_token>`

All endpoints are tenant-scoped — data is filtered by the `custom:tenant_id` claim in the JWT.

**Role enforcement:** Every endpoint requires a minimum role. Roles in ascending order: `viewer < analyst < admin < owner`. See [`docs/rbac.md`](rbac.md) for the full permission matrix.

### Auth

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/auth/provision` | `X-Provision-Secret` | Called by Post Confirmation Lambda. Creates Tenant record, sets Cognito custom attributes. |

**Provision request body:**
```json
{
  "sub": "cognito-user-sub-uuid",
  "email": "user@company.com",
  "company_name": "Acme Corp",
  "username": "user@company.com",
  "user_pool_id": "us-west-2_xxxxxxxx"
}
```

---

### Scans

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/scans/` | analyst | List all scans for the current tenant |
| POST | `/scans/` | analyst | Create a new scan, enqueue to SQS |
| GET | `/scans/{id}` | analyst | Get a specific scan (tenant-scoped) |

**Create scan request:**
```json
{
  "name": "AWS Production",
  "provider": "aws",
  "config": {}
}
```

**Scan response:**
```json
{
  "id": "uuid",
  "name": "AWS Production",
  "provider": "aws",
  "status": "pending | running | completed | failed",
  "result_summary": { ... },
  "created_at": "2024-01-01T00:00:00"
}
```

**`result_summary` shape (when completed):**
```json
{
  "assets_discovered": 243,
  "asset_breakdown": { "EC2 Instances": 45, "IAM Roles": 80, ... },
  "vulnerabilities": {
    "total": 42, "critical": 6, "high": 12, "medium": 18, "low": 6
  },
  "attack_paths": [
    { "name": "Public S3 → Data Exfiltration", "severity": "critical", "techniques": ["T1530", "T1005"] }
  ],
  "attack_paths_found": 3,
  "risk_score": 7.4,
  "scan_duration_seconds": 87,
  "scanned_at": "2024-01-01T00:00:00"
}
```

---

### Attack Paths

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/attack-paths/{scan_id}` | analyst | Get full attack graph for a scan |
| GET | `/attack-paths/blast-radius/{node_id}` | analyst | Get all assets reachable from a compromised node |

**Attack paths response:**
```json
{
  "scan_id": "uuid",
  "nodes": [
    {
      "id": "abcd1234-EC2-0",
      "name": "EC2 Instance 1",
      "type": "EC2",
      "internet_facing": true,
      "critical": false,
      "severity": "high",
      "cvss_score": 8.1,
      "metadata": {}
    }
  ],
  "edges": [
    { "source": "node-id-a", "target": "node-id-b", "type": "CAN_REACH" }
  ],
  "paths": [
    {
      "node_ids": ["node-id-a", "node-id-b", "node-id-c"],
      "severity": "critical",
      "techniques": ["T1190", "T1021"],
      "entry": "EC2 Instance 1",
      "target": "RDS Instance 1"
    }
  ]
}
```

Cypher query logic:
- Entry points: nodes where `internet_facing = true`
- Targets: nodes where `critical = true`
- Max hops: 6
- Relationship types traversed: `CAN_REACH`, `HAS_ROLE`, `EXPOSES`, `TRIGGERS`
- All nodes + edges scoped to `scan_id` + `tenant_id`

---

### Templates

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/templates/` | none (public) | List all public industry templates |
| GET | `/templates/industries` | none (public) | List of available industry names |
| GET | `/templates/{id}` | none (public) | Get a specific template |
| POST | `/templates/{id}/load` | admin | Load template into tenant graph — **stub, not implemented** |

**Template response:**
```json
{
  "id": "uuid",
  "name": "HIPAA-Compliant Hospital Network",
  "industry": "Healthcare",
  "description": "...",
  "node_count": 48,
  "edge_count": 62,
  "compliance_frameworks": ["HIPAA", "HITECH"]
}
```

---

### Members

| Method | Path | Min Role | Description |
|--------|------|----------|-------------|
| GET | `/members/` | admin | List all members of the current tenant |
| POST | `/members/invite` | admin | Invite a new member by email |
| PATCH | `/members/{id}/role` | owner | Change a member's role |
| DELETE | `/members/{id}` | owner | Remove a member from the tenant |

**Invite request:**
```json
{
  "email": "analyst@company.com",
  "role": "analyst"
}
```
Roles that can be invited: `analyst`, `admin`, `viewer`. The `owner` role cannot be assigned via invite — use `PATCH /members/{id}/role` to transfer ownership.

**Member response:**
```json
{
  "id": "uuid",
  "email": "analyst@company.com",
  "role": "analyst",
  "status": "active | invited | suspended",
  "invited_by": "owner@company.com",
  "created_at": "2024-01-01T00:00:00"
}
```

**Change role request:**
```json
{ "role": "admin" }
```

---

## Error Format

All APIs return errors as:
```json
{ "detail": "Error message" }
```

HTTP status codes follow standard conventions:
- `400` — validation error
- `401` — missing or invalid auth
- `403` — wrong tenant or insufficient role
- `404` — resource not found
- `500` — internal error
