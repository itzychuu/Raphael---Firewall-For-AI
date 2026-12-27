"""Centralized configuration and secrets validation for RAPHAEL."""
import os
from dataclasses import dataclass, field
from typing import List
from dotenv import load_dotenv

load_dotenv(override=False)


@dataclass
class RaphaelSettings:
    env: str = "development"
    auth_mode: str = "dev"
    jwt_secret: str = ""
    jwt_issuer: str = "raphael-gateway"
    jwt_audience: str = "raphael-api"
    jwt_algorithm: str = "HS256"
    jwt_ttl_seconds: int = 3600
    hmac_secret: str = ""
    db_path: str = os.path.join("data", "raphael.db")
    ollama_url: str = "http://127.0.0.1:11434/api/chat"
    ollama_model: str = "qwen3:4b-instruct"
    max_request_bytes: int = 65536
    cors_origins: List[str] = field(default_factory=list)


def load_settings() -> RaphaelSettings:
    env = os.getenv("RAPHAEL_ENV", "development").strip().lower()
    default_auth = "jwt" if env == "production" else "dev"
    auth_mode = os.getenv("RAPHAEL_AUTH_MODE", default_auth).strip().lower()

    raw_origins = os.getenv("RAPHAEL_CORS_ORIGINS", "")
    if raw_origins.strip():
        cors_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
    elif env == "development":
        cors_origins = ["http://localhost:3000", "http://127.0.0.1:8000"]
    else:
        cors_origins = []

    return RaphaelSettings(
        env=env,
        auth_mode=auth_mode,
        jwt_secret=os.getenv("RAPHAEL_JWT_SECRET", "").strip(),
        jwt_issuer=os.getenv("RAPHAEL_JWT_ISSUER", "raphael-gateway").strip(),
        jwt_audience=os.getenv("RAPHAEL_JWT_AUDIENCE", "raphael-api").strip(),
        jwt_algorithm=os.getenv("RAPHAEL_JWT_ALGORITHM", "HS256").strip(),
        jwt_ttl_seconds=int(os.getenv("RAPHAEL_JWT_TTL_SECONDS", "3600")),
        hmac_secret=os.getenv("RAPHAEL_SECRET_KEY", "").strip(),
        db_path=os.getenv("RAPHAEL_DB_PATH", os.path.join("data", "raphael.db")).strip(),
        ollama_url=os.getenv("RAPHAEL_OLLAMA_URL", "http://127.0.0.1:11434/api/chat").strip(),
        ollama_model=os.getenv("RAPHAEL_OLLAMA_MODEL", "qwen3:4b-instruct").strip(),
        max_request_bytes=int(os.getenv("RAPHAEL_MAX_REQUEST_BYTES", "65536")),
        cors_origins=cors_origins,
    )


def validate_startup_config(settings: RaphaelSettings | None = None) -> RaphaelSettings:
    """Validate configuration and fail securely if production secrets or auth settings are unsafe."""
    cfg = settings or load_settings()

    if cfg.env not in ("development", "production", "test"):
        raise RuntimeError(f"Invalid RAPHAEL_ENV '{cfg.env}'. Must be 'development', 'test', or 'production'.")

    if cfg.auth_mode not in ("dev", "jwt"):
        raise RuntimeError(f"Invalid RAPHAEL_AUTH_MODE '{cfg.auth_mode}'. Must be 'dev' or 'jwt'.")

    if cfg.max_request_bytes < 1024:
        raise RuntimeError("RAPHAEL_MAX_REQUEST_BYTES must be at least 1024 bytes.")

    if cfg.env == "production":
        if cfg.auth_mode == "dev":
            raise RuntimeError("Production startup blocked: RAPHAEL_AUTH_MODE='dev' is forbidden in production.")
        if not cfg.jwt_secret or len(cfg.jwt_secret) < 32:
            raise RuntimeError("Production startup blocked: RAPHAEL_JWT_SECRET must be set (>= 32 chars).")
        if not cfg.hmac_secret or len(cfg.hmac_secret) < 32:
            raise RuntimeError("Production startup blocked: RAPHAEL_SECRET_KEY must be set (>= 32 chars).")

    if cfg.auth_mode == "jwt" and (not cfg.jwt_secret or len(cfg.jwt_secret) < 16):
        raise RuntimeError("Startup blocked: RAPHAEL_AUTH_MODE='jwt' requires RAPHAEL_JWT_SECRET (>= 16 chars).")

    return cfg
