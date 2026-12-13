# RAPHAEL — Milestone 3: Configuration & Secrets Management Report

- **Centralized Module**: [`app/config.py`](file:///d:/RAPHAEL/app/config.py) (`RaphaelSettings`, `load_settings`, `validate_startup_config`).
- **Template**: [`.env.example`](file:///d:/RAPHAEL/.env.example) provides placeholders only; `.env` and `data/.secret_key` are excluded in [`.gitignore`](file:///d:/RAPHAEL/.gitignore).
- **Production Fail-Closed Rules**:
  - `RAPHAEL_AUTH_MODE=dev` is forbidden when `RAPHAEL_ENV=production`.
  - `RAPHAEL_JWT_SECRET` (`>= 32` chars) and `RAPHAEL_SECRET_KEY` (`>= 32` chars) are mandatory in `production`; no insecure fallback secret is auto-generated in `production`.
- **Secret Generation**: `python -c "import secrets; print(secrets.token_hex(32))"`.
