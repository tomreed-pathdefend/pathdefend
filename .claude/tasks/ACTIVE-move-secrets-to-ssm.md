# TASK: Move hardcoded secrets to SSM Parameter Store
STATUS: ACTIVE
TEAM: INFRA
CREATED: 2026-06-27
BLOCKED_BY: nothing

## Objective

Three high-severity secrets are hardcoded in CDK source files. Move them to AWS SSM Parameter Store and update the stacks to read from SSM at synth time. This eliminates secrets from version control.

## Context

- Read first: `docs/infrastructure.md`, `docs/security.md#high-severity`
- Secrets to move:
  1. **Agent API key** — currently hardcoded string in `infrastructure/compute_stack.py:108` env block
  2. **Provision secret** — hardcoded in `infrastructure/app.py:19` and passed into both `AuthStack` and `ComputeStack`
  3. **Neo4j password** — hardcoded as `PathDefend!` in `infrastructure/data_stack.py:53` and in the EC2 user data script
- Target: AWS SSM Parameter Store (SecureString type) for all three
- When moving a secret, the ECS task definition env/secrets block must be updated in the **same deployment**

## Scope

- **Change:** `infrastructure/app.py`, `infrastructure/infrastructure/compute_stack.py`, `infrastructure/infrastructure/data_stack.py`, `infrastructure/infrastructure/auth_stack.py`
- **Do NOT touch:** `backend/`, `frontend/`, `local_stack/`, `lambda/`

## Acceptance Criteria

- [ ] Agent API key stored in SSM at `/pathdefend/agent-api-key` (SecureString)
- [ ] Provision secret stored in SSM at `/pathdefend/provision-secret` (SecureString)
- [ ] Neo4j password stored as a **generated** Secrets Manager secret (replacing the hardcoded `PathDefend!`), not SSM — because it's already partially in Secrets Manager
- [ ] CDK stacks read values from SSM/Secrets Manager using CDK constructs (not hardcoded strings)
- [ ] ECS task definition injects secrets correctly — no plaintext secrets in `environment` block
- [ ] `cdk synth` completes cleanly
- [ ] `cdk diff` reviewed and documented in task notes before any deploy
- [ ] `docs/security.md` updated — mark all three high-severity secret items as resolved
- [ ] SECURITY review completed before marking DONE (PRIVACY_SENSITIVE: yes)

## Notes

<!-- Document the cdk diff output here before deploying -->
<!-- Tag this task for SECURITY review before closing -->

PRIVACY_SENSITIVE: yes
SECURITY_REVIEW_REQUIRED: yes
