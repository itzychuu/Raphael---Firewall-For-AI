# RAPHAEL — Milestone 3: Authentication & Identity Report

- **Library**: `PyJWT>=2.8.0,<3.0.0` (standard maintained JWT library; no custom cryptography).
- **Validated Claims**: Signature (`HS256`), `exp`, `iss` (`RAPHAEL_JWT_ISSUER`), `aud` (`RAPHAEL_JWT_AUDIENCE`), `sub`, and `role`.
- **Anti-Impersonation**: Authenticated `user_id` and `role` are derived exclusively from the validated JWT; supplying a different `user_id` in `/approvals/{id}/execute` returns HTTP `403` and logs `AuditEventType.AUTHZ_FAILURE`.
- **Dev Fallback Isolation**: `RAPHAEL_AUTH_MODE=dev` is strictly rejected when `RAPHAEL_ENV=production`.
- **Audit**: All authentication failures log `AuditEventType.AUTH_FAILURE` without exposing JWT secrets.
