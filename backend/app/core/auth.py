import time
import httpx
from jose import jwk, jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import get_db

security = HTTPBearer()

JWKS_URL = (
    f"https://cognito-idp.{settings.cognito_region}.amazonaws.com/"
    f"{settings.cognito_user_pool_id}/.well-known/jwks.json"
)

_jwks_cache = None
_jwks_fetched_at = 0
_JWKS_TTL = 3600  # 1 hour


def _get_jwks():
    global _jwks_cache, _jwks_fetched_at
    if _jwks_cache is None or (time.time() - _jwks_fetched_at) > _JWKS_TTL:
        response = httpx.get(JWKS_URL)
        _jwks_cache = response.json()["keys"]
        _jwks_fetched_at = time.time()
    return _jwks_cache


def verify_token(token: str) -> dict:
    keys = _get_jwks()
    header = jwt.get_unverified_header(token)
    key = next((k for k in keys if k["kid"] == header["kid"]), None)
    if not key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token key")

    public_key = jwk.construct(key)
    payload = jwt.decode(
        token,
        public_key,
        algorithms=["RS256"],
        audience=settings.cognito_client_id,
    )

    if payload.get("exp", 0) < time.time():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")

    if payload.get("token_use") not in ("id", "access"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    return payload


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    return verify_token(credentials.credentials)


def get_current_member(
    user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Resolve the authenticated user to their TenantMember record."""
    from app.models.member import TenantMember

    sub = user.get("sub")
    member = db.query(TenantMember).filter(
        TenantMember.user_sub == sub,
    ).first()

    if not member:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this tenant")

    if member.status != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account suspended")

    return member


def require_role(*roles: str):
    """Dependency factory — enforces that the member has one of the given roles."""
    def _check(member=Depends(get_current_member)):
        if member.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires one of roles: {', '.join(roles)}",
            )
        return member
    return _check


# Convenience shorthand — ordered from least to most privileged
def require_viewer():
    return require_role("viewer", "analyst", "admin", "owner")

def require_analyst():
    return require_role("analyst", "admin", "owner")

def require_admin():
    return require_role("admin", "owner")

def require_owner():
    return require_role("owner")


# ── Legacy helper kept for internal use (provision endpoint) ──────────────────

def get_tenant_id(user: dict = Depends(get_current_user)) -> str:
    """Used only by the provision endpoint (no member row exists yet)."""
    tenant_id = user.get("custom:tenant_id")
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No tenant assigned")
    return tenant_id
