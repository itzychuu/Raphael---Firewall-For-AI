# RAPHAEL — Milestone 3: Architecture Review

RAPHAEL preserves its core security invariant: **The agent proposes. RAPHAEL authorizes. The executor enforces.**

## Production Hardening Additions
1. **Authentication & Identity (`app/security/auth.py`)**: Signed HS256 JWT validation via `PyJWT` (`sub`, `role`, `iss`, `aud`, `exp`), rejecting missing/invalid tokens in `jwt` or `production` mode while keeping explicit `dev` fallback strictly disabled in `production`.
2. **Centralized RBAC (`app/security/rbac.py`)**: `ADMIN`, `OPERATOR`, and `USER` roles with explicit permission mappings enforced at both API and `SecurityContext` tool-execution layers.
3. **Centralized Configuration (`app/config.py`)**: Startup validation (`validate_startup_config`) failing closed on missing production secrets or unsafe `dev` auth mode.
4. **API Hardening (`app/main.py`)**: Request size limit (`413`), security headers (`nosniff`, `DENY`, `no-store`, `no-referrer`), CORS, and `/health/live`, `/health/ready` probes.
5. **Database & Deployment (`app/database/storage.py`, `Dockerfile`, `docker-compose.yml`)**: SQLite `PRAGMA busy_timeout=5000`, `schema_version` tracking, non-root container, and persistent volume config.
