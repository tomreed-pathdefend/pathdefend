# TASK: Add HTTPS to backend and frontend ALBs
STATUS: ACTIVE
TEAM: INFRA
CREATED: 2026-06-27
BLOCKED_BY: ACTIVE-move-secrets-to-ssm.md (deploy together to minimize windows)

## Objective

Both ALBs (backend and frontend) currently run on port 80 with no TLS. Add ACM certificates and HTTPS (443) listeners, and add an HTTP → HTTPS redirect on port 80.

## Context

- Read first: `docs/infrastructure.md`
- Files to modify: `infrastructure/infrastructure/compute_stack.py`, `infrastructure/infrastructure/frontend_stack.py`
- Requires a domain name and ACM certificate ARN. If no domain is configured yet, this task should create the ACM cert request and document the DNS validation step.
- The backend ELB DNS is currently: `http://PathDe-Backe-QbNYUgsEshAR-1353022233.us-west-2.elb.amazonaws.com`
- CORS in `backend/app/main.py` may need updating if the backend URL changes — coordinate with BACKEND team

## Scope

- **Change:** `infrastructure/infrastructure/compute_stack.py`, `infrastructure/infrastructure/frontend_stack.py`
- **Coordinate with BACKEND** if the backend URL changes (CORS allowed origins)
- **Do NOT touch:** `backend/`, `frontend/`, `local_stack/`, `lambda/`

## Acceptance Criteria

- [ ] HTTPS (443) listener on backend ALB with valid ACM certificate
- [ ] HTTPS (443) listener on frontend ALB with valid ACM certificate
- [ ] HTTP (80) listener redirects to HTTPS on both ALBs
- [ ] `cdk synth` completes cleanly
- [ ] `cdk diff` reviewed before deploy
- [ ] Backend URL updated in `infrastructure/app.py` `BACKEND_URL` if the domain changes
- [ ] CORS origins in `backend/app/main.py` updated if needed
- [ ] `docs/security.md` updated — mark both HTTPS high-severity items as resolved

## Notes

<!-- Document domain name and ACM cert ARN once provisioned -->
<!-- Document DNS validation steps if cert is pending validation -->
