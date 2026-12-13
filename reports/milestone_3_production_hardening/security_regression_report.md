# RAPHAEL — Milestone 3: Security Regression Report

All Milestone 3 security tests in [`tests/test_milestone3_production_hardening.py`](file:///d:/RAPHAEL/tests/test_milestone3_production_hardening.py) (11 tests) and the full existing offline regression suite (183 tests) were executed without requiring a live Ollama server.

## Coverage Verified
- **Authentication (6 tests)**: Missing token (`401` + `AUTH_FAILURE`), invalid signature, expired token, wrong issuer/audience, user impersonation (`403` + `AUTHZ_FAILURE`), role manipulation (`401`), and disabled `dev` auth in `production`.
- **Authorization / RBAC (2 tests)**: `/admin/audit` restricted to `ADMIN`, `USER` blocked from approvals and `database_read`, `OPERATOR` blocked from self-approval.
- **Configuration (1 test)**: `validate_startup_config` fails securely on missing/short production secrets and `dev` auth in `production`.
- **API Hardening (1 test)**: Security headers, `/health/live` & `/health/ready`, `413` oversized request rejection, and CORS preflight.
- **Persistence & Concurrency (1 test)**: `schema_version` table initialized and 6-thread atomic `transition_approval_status` allows at most 1 success.
