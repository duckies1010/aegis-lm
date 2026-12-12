import secrets
import time
from collections import OrderedDict
from functools import lru_cache
from threading import Lock
from typing import Annotated, Literal

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from aegis_lm.core.config import get_settings

UserRole = Literal["user", "admin"]
SAFE_ID_PATTERN = r"^[A-Za-z0-9_.-]+$"

# Fixed sandbox directory: server assigns roles (clients can never self-assign admin)
SANDBOX_USERS: dict[str, UserRole] = {
    "user_A": "user",
    "user_B": "user",
    "admin": "admin",
}


class AuthenticatedUser(BaseModel):
    user_id: str
    role: UserRole
    kid: str
    jti: str


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(min_length=1, max_length=64, examples=["user_A"], pattern=SAFE_ID_PATTERN)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    user_id: str
    role: UserRole
    kid: str
    jti: str
    expires_in: int


class RotateResponse(BaseModel):
    active_kid: str
    valid_kids: list[str]


class JWTKeyRing:
    """Thread-safe HS256 JWT manager with zero-downtime `kid` rotation (RFC 7518)."""

    ALGORITHM = "HS256"
    MIN_SECRET_BYTES = 32
    CLOCK_SKEW_LEEWAY_S = 5

    def __init__(
        self,
        initial_secret: str | None = None,
        max_keys: int = 2,
        token_ttl_seconds: int = 1800,
        issuer: str = "aegis-shopbot",
        audience: str = "aegis-shopbot-api",
    ) -> None:
        if max_keys < 1:
            raise ValueError("max_keys must be >= 1")
        if token_ttl_seconds <= 0:
            raise ValueError("token_ttl_seconds must be positive")
        if (
            initial_secret is not None
            and len(initial_secret.encode("utf-8")) < self.MIN_SECRET_BYTES
        ):
            raise ValueError(
                f"HS256 JWT secret must be at least {self.MIN_SECRET_BYTES} bytes (RFC 7518)"
            )

        self.max_keys = max_keys
        self.token_ttl_seconds = token_ttl_seconds
        self.issuer = issuer
        self.audience = audience
        self._lock = Lock()
        self._counter = 1
        self._keys: OrderedDict[str, str] = OrderedDict()
        self._keys["k1"] = initial_secret or secrets.token_urlsafe(32)

    @property
    def active_kid(self) -> str:
        with self._lock:
            return next(reversed(self._keys))

    def valid_kids(self) -> list[str]:
        with self._lock:
            return list(self._keys.keys())

    def rotate(self) -> tuple[str, list[str]]:
        """Generate a new active 256-bit+ key and evict keys beyond `max_keys`."""
        with self._lock:
            self._counter += 1
            new_kid = f"k{self._counter}"
            self._keys[new_kid] = secrets.token_urlsafe(32)
            while len(self._keys) > self.max_keys:
                self._keys.popitem(last=False)
            return new_kid, list(self._keys.keys())

    def issue_token(self, user_id: str, role: UserRole) -> TokenResponse:
        now = int(time.time())
        jti = secrets.token_hex(16)
        with self._lock:
            kid = next(reversed(self._keys))
            key_material = self._keys[kid]

        payload = {
            "sub": user_id,
            "role": role,
            "iss": self.issuer,
            "aud": self.audience,
            "jti": jti,
            "iat": now,
            "nbf": now,
            "exp": now + self.token_ttl_seconds,
        }
        token = jwt.encode(
            payload,
            key_material,
            algorithm=self.ALGORITHM,
            headers={"kid": kid},
        )
        return TokenResponse(
            access_token=token,
            user_id=user_id,
            role=role,
            kid=kid,
            jti=jti,
            expires_in=self.token_ttl_seconds,
        )

    def verify_token(self, token: str) -> AuthenticatedUser:
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        kid = header.get("kid")

        if alg != self.ALGORITHM:
            raise jwt.InvalidAlgorithmError("Unsupported JWT algorithm")
        if not isinstance(kid, str) or not kid:
            raise jwt.InvalidTokenError("Missing JWT kid header")

        # Strict RAM-only lookup prevents kid path traversal / injection attacks
        with self._lock:
            key_material = self._keys.get(kid)

        if key_material is None:
            raise jwt.InvalidTokenError("Unknown or retired JWT key ID")

        claims = jwt.decode(
            token,
            key_material,
            algorithms=[self.ALGORITHM],
            issuer=self.issuer,
            audience=self.audience,
            leeway=self.CLOCK_SKEW_LEEWAY_S,
            options={"require": ["exp", "sub", "role", "iss", "aud", "jti"]},
        )
        sub = claims.get("sub")
        role = claims.get("role")
        jti = claims.get("jti")
        if (
            not isinstance(sub, str)
            or not sub
            or role not in ("user", "admin")
            or not isinstance(jti, str)
            or not jti
        ):
            raise jwt.InvalidTokenError("Invalid JWT claims")

        return AuthenticatedUser(user_id=sub, role=role, kid=kid, jti=jti)


bearer_scheme = HTTPBearer(auto_error=False)


@lru_cache
def get_key_ring() -> JWTKeyRing:
    settings = get_settings()
    return JWTKeyRing(
        initial_secret=settings.aegis_jwt_secret,
        max_keys=settings.aegis_jwt_max_keys,
        token_ttl_seconds=settings.aegis_jwt_ttl_seconds,
        issuer=settings.aegis_jwt_issuer,
        audience=settings.aegis_jwt_audience,
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    key_ring: Annotated[JWTKeyRing, Depends(get_key_ring)],
) -> AuthenticatedUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return key_ring.verify_token(credentials.credentials)
    except jwt.PyJWTError as exc:
        # Generic message to client prevents error-oracle fingerprinting
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def require_admin(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
) -> AuthenticatedUser:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return user
