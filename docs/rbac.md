# RBAC — Role-Based Access Control

PathDefend uses a multi-tenant RBAC model. Every authenticated user belongs to exactly one tenant and has exactly one role within that tenant. Roles are stored in PostgreSQL — not in Cognito — and enforced in the FastAPI backend on every request.

> **Implementation status:** Designed, not yet built. See the bottom of this file for the build checklist.

---

## Role Definitions

| Role | Assigned To | Description |
|------|-------------|-------------|
| `owner` | The person who registered the tenant | Full access including billing, member management, and tenant deletion |
| `admin` | Promoted by the owner | Full access except billing and tenant deletion |
| `analyst` | Invited security team member | Can run scans and view all results and attack paths |
| `viewer` | Read-only stakeholder (e.g. school board member, auditor) | Can view completed scan results only — no write actions |

The registrant is always created as `owner`. There is exactly one `owner` per tenant. The owner can promote an `admin` to `owner` (transferring ownership), which demotes them to `admin`.

---

## Permission Matrix

| Action | owner | admin | analyst | viewer |
|--------|:-----:|:-----:|:-------:|:------:|
| View scan results | ✓ | ✓ | ✓ | ✓ |
| View attack paths | ✓ | ✓ | ✓ | ✗ |
| Create / run scans | ✓ | ✓ | ✓ | ✗ |
| Load industry templates | ✓ | ✓ | ✗ | ✗ |
| View team members | ✓ | ✓ | ✗ | ✗ |
| Invite members | ✓ | ✓ | ✗ | ✗ |
| Change member roles | ✓ | ✗ | ✗ | ✗ |
| Remove members | ✓ | ✗ | ✗ | ✗ |
| View / update settings | ✓ | ✓ | ✗ | ✗ |
| Manage cloud integrations | ✓ | ✓ | ✗ | ✗ |
| Transfer ownership | ✓ | ✗ | ✗ | ✗ |
| Delete tenant | ✓ | ✗ | ✗ | ✗ |

---

## Data Model

### `tenant_members` table

```
tenant_members
├── id          UUID       PK
├── tenant_id   UUID       FK → tenants.id  (indexed)
├── user_sub    VARCHAR    Cognito sub UUID — unique per tenant
├── email       VARCHAR    Used for invitations before Cognito account exists
├── role        ENUM       owner | admin | analyst | viewer
├── invited_by  VARCHAR    sub of the member who sent the invite (null for owner)
├── status      ENUM       active | invited | suspended
└── created_at  DATETIME
```

**Unique constraint:** `(tenant_id, user_sub)` — a user can only have one role per tenant.

**Unique constraint:** `(tenant_id, email)` — prevents duplicate invite emails.

### Relationship to `tenants`

`tenants.owner_sub` is a denormalized fast-path to identify the account owner without a join. It does not replace `tenant_members` — role checks always query `tenant_members`.

### Why roles are NOT in Cognito

`custom:role` was written to Cognito during initial provisioning but is never enforced there. Storing roles in Cognito would require a Cognito API call to change a role, would make the JWT the source of truth for authorization, and would break down for invited users (who have a role before they have a Cognito account). Roles live in RDS.

`custom:tenant_id` remains in Cognito because it is needed for every request and must be available without a DB lookup.

---

## Auth Dependency Chain

Three FastAPI dependencies, used in sequence:

```python
get_current_user()
  Verifies the Cognito ID token (RS256, JWKS)
  Returns: raw JWT payload dict (contains sub, custom:tenant_id)

get_current_member(user = Depends(get_current_user))
  Queries tenant_members WHERE user_sub = sub AND tenant_id = custom:tenant_id
  Raises 403 if not found or status != 'active'
  Returns: TenantMember ORM object (with .role)

require_role(*roles)
  Factory that returns a dependency checking member.role in allowed_roles
  Raises 403 if insufficient
  Returns: TenantMember (passes through for use in endpoint)
```

### Usage in endpoints

```python
# Anyone in the tenant (analyst and above):
@router.get("/scans/")
def list_scans(member: TenantMember = Depends(require_role("analyst", "admin", "owner"))):
    ...

# Admin and above only:
@router.post("/members/invite")
def invite_member(member: TenantMember = Depends(require_role("admin", "owner"))):
    ...

# Owner only:
@router.delete("/members/{id}")
def remove_member(member: TenantMember = Depends(require_role("owner"))):
    ...
```

---

## Endpoint Permission Map

| Method | Path | Min Role |
|--------|------|----------|
| GET | `/scans/` | analyst |
| POST | `/scans/` | analyst |
| GET | `/scans/{id}` | analyst |
| GET | `/attack-paths/{scan_id}` | analyst |
| GET | `/attack-paths/blast-radius/{node_id}` | analyst |
| GET | `/templates/` | viewer |
| POST | `/templates/{id}/load` | admin |
| GET | `/settings/` | admin |
| PATCH | `/settings/` | admin |
| GET | `/members/` | admin |
| POST | `/members/invite` | admin |
| PATCH | `/members/{id}/role` | owner |
| DELETE | `/members/{id}` | owner |

---

## Invitation Flow

```
1. Admin → POST /api/v1/members/invite { email, role }
      → validate: role must be analyst, admin, or viewer (cannot invite owner)
      → create tenant_members row (status=invited, no user_sub yet)
      → call Cognito AdminCreateUser (sends invite email with temp password)

2. Invitee receives email → sets password in Cognito hosted UI

3. Cognito fires Post Confirmation Lambda
      → Lambda receives sub + email
      → checks tenant_members for row WHERE email = ? AND status = 'invited'
      → if found: sets custom:tenant_id from that row, updates row: user_sub = sub, status = active
      → if not found: normal new-tenant registration flow (creates Tenant + owner member)

4. Invitee logs in → JWT carries custom:tenant_id → get_current_member() finds their row
```

Key invariant: **an invitee never creates a new tenant**. The Post Confirmation Lambda decides which path to take based on whether a `tenant_members` invited row exists for the email.

---

## Registration Flow (Owner Path)

When a brand-new user registers (not an invitee):

```
1. User fills /register form → Cognito sign-up
2. User confirms email → Post Confirmation Lambda fires
3. Lambda: no invited row for this email → new tenant path
4. Lambda → POST /api/v1/auth/provision { sub, email, company_name, ... }
5. Backend:
      → creates Tenant record
      → creates TenantMember(role='owner', status='active', user_sub=sub)
      → calls Cognito AdminUpdateUserAttributes: custom:tenant_id = tenant.id
6. User's next login: JWT contains custom:tenant_id → fully provisioned
```

---

## Member Status Transitions

```
invited  →  active     (invitee confirms email and logs in)
active   →  suspended  (owner suspends — blocks login without deletion)
suspended → active     (owner reinstates)
active   →  deleted    (owner removes — row deleted from tenant_members)
```

Suspended users: `get_current_member()` returns 403 before role check. Their Cognito account is not disabled — only `tenant_members.status` gates access.

---

## Build Checklist

The following must be implemented before RBAC is enforced:

- [ ] `TenantMember` SQLAlchemy model (`backend/app/models/member.py`)
- [ ] Alembic migration for `tenant_members` table
- [ ] `get_current_member()` and `require_role()` in `backend/app/core/auth.py`
- [ ] Update `auth/provision` to create `TenantMember(role='owner')` alongside `Tenant`
- [ ] Update Post Confirmation Lambda to detect invited vs. new-tenant path
- [ ] `members` router (`backend/app/api/v1/endpoints/members.py`)
  - `GET /members/` — list tenant members
  - `POST /members/invite` — invite by email + role
  - `PATCH /members/{id}/role` — change role (owner only)
  - `DELETE /members/{id}` — remove member (owner only)
- [ ] Apply `require_role()` to all existing endpoints (replace bare `get_tenant_id`)
- [ ] Frontend: Settings → Team page (member list + invite form)
- [ ] Remove `custom:role` from Cognito token reads (roles come from DB now)
