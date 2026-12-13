"""JWT Authentication and Identity Extraction for RAPHAEL."""
from dataclasses import dataclass
from typing import Optional
import jwt
from fastapi import HTTPException, Request, status

from app.config import RaphaelSettings, load_settings
from app.firewall.audit import log_audit_event
from app.models.schemas import AuditEventType, Decision
from app.security.rbac import Role, get_permissions_for_role


@dataclass(frozen=True)
class AuthenticatedIdentity:
    user_id: str
    role: Role
    permissions: tuple[str, ...]
    is_dev_fallback: bool = False


def issue_access_token(
    user_id: str,
    role: Role = Role.USER,
    settings: Optional[RaphaelSettings] = None,
    ttl_seconds: Optional[int] = None,
) -> str:
    """Issue a signed HS256 JWT access token (utility for tests and local tooling)."""
    import time
    cfg = settings or load_settings()
    if not cfg.jwt_secret:
        raise RuntimeError("Cannot issue JWT: RAPHAEL_JWT_SECRET is not configured.")
    now = int(time.time())
    exp = now + (ttl_seconds if ttl_seconds is not None else cfg.jwt_ttl_seconds)
    payload = {
        "sub": user_id,
        "role": role.value,
        "iss": cfg.jwt_issuer,
        "aud": cfg.jwt_audience,
        "iat": now,
        "exp": exp,
    }
    return jwt.encode(payload, cfg.jwt_secret, algorithm=cfg.jwt_algorithm)


def decode_access_token(token: str, settings: Optional[RaphaelSettings] = None) -> AuthenticatedIdentity:
    """Validate JWT signature, expiration, issuer, audience, and role."""
    cfg = settings or load_settings()
    if not cfg.jwt_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable: JWT secret is not configured.",
        )
    try:
        claims = jwt.decode(
            token,
            cfg.jwt_secret,
            algorithms=[cfg.jwt_algorithm],
            issuer=cfg.jwt_issuer,
            audience=cfg.jwt_audience,
            options={"require": ["sub", "exp", "iss", "aud", "role"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication token has expired.")
    except jwt.InvalidIssuerError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token issuer.")
    except jwt.InvalidAudienceError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token audience.")
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication token.")

    sub = str(claims.get("sub", "")).strip()
    raw_role = str(claims.get("role", "")).strip().upper()
    if not sub or raw_role not in Role._value2member_map_:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token identity or role.")

    role = Role(raw_role)
    return AuthenticatedIdentity(
        user_id=sub,
        role=role,
        permissions=tuple(get_permissions_for_role(role)),
        is_dev_fallback=False,
    )


def authenticate_request(request: Request, settings: Optional[RaphaelSettings] = None) -> AuthenticatedIdentity:
    """Authenticate an incoming FastAPI request using JWT or explicit dev mode."""
    cfg = settings or load_settings()
    auth_header = request.headers.get("Authorization", "").strip()

    if auth_header:
        if not auth_header.lower().startswith("bearer "):
            log_audit_event(
                event_type=AuditEventType.AUTH_FAILURE,
                policy_decision=Decision.BLOCK,
                outcome="malformed_authorization_header",
                risk_score=70,
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid Authorization header format.")
        token = auth_header[7:].strip()
        try:
            return decode_access_token(token, settings=cfg)
        except HTTPException as exc:
            log_audit_event(
                event_type=AuditEventType.AUTH_FAILURE,
                policy_decision=Decision.BLOCK,
                outcome="jwt_validation_failed",
                risk_score=75,
                details={"reason": exc.detail},
            )
            raise

    # No Authorization header provided
    if cfg.env != "production" and cfg.auth_mode == "dev":
        return AuthenticatedIdentity(
            user_id="default_user",
            role=Role.OPERATOR,
            permissions=tuple(get_permissions_for_role(Role.OPERATOR)),
            is_dev_fallback=True,
        )

    log_audit_event(
        event_type=AuditEventType.AUTH_FAILURE,
        policy_decision=Decision.BLOCK,
        outcome="missing_authentication_token",
        risk_score=70,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required: missing Bearer token.",
    )


def require_permission(identity: AuthenticatedIdentity, permission: str, correlation_id: Optional[str] = None) -> None:
    """Enforce RBAC permission check, logging AUTHZ_FAILURE on denial."""
    if permission not in identity.permissions:
        log_audit_event(
            event_type=AuditEventType.AUTHZ_FAILURE,
            policy_decision=Decision.BLOCK,
            outcome="rbac_permission_denied",
            risk_score=80,
            correlation_id=correlation_id,
            user_id=identity.user_id,
            details={"role": identity.role.value, "required_permission": permission},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Forbidden: role '{identity.role.value}' lacks permission '{permission}'.",
        )
