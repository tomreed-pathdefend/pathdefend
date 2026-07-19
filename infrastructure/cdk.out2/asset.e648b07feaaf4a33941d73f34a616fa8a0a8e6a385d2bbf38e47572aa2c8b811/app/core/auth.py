import time
import httpx
from jose import jwk, jwt
from jose.utils import base64url_decode
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.core.config import settings

security = HTTPBearer()

JWKS_URL = (
    f"https://cognito-idp.{settings.cognito_region}.amazonaws.com/"
    f"{settings.cognito_user_pool_id}/.well-known/jwks.json"
)

_jwks_cache = None


def _get_jwks():
    global _jwks_cache
    if _jwks_cache is None:
        response = httpx.get(JWKS_URL)
        _jwks_cache = response.json()["keys"]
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

    # Accept both ID tokens (token_use=id, carries custom:tenant_id) and
    # access tokens.  Reject anything else.
    if payload.get("token_use") not in ("id", "access"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

    return payload


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    return verify_token(credentials.credentials)


def get_tenant_id(user: dict = Depends(get_current_user)) -> str:
    tenant_id = user.get("custom:tenant_id")
    if not tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="No tenant assigned")
    return tenant_id
