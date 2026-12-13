# RAPHAEL — Milestone 3: API Hardening Report

- **Request Size Limit**: Middleware enforces `RAPHAEL_MAX_REQUEST_BYTES` (default `65536` bytes) via `Content-Length` and body length, returning HTTP `413` on oversized requests.
- **Security Headers**: Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `X-XSS-Protection: 0`.
- **CORS**: `CORSMiddleware` configured via `RAPHAEL_CORS_ORIGINS` (empty allowlist in `production` unless explicitly configured; `GET`/`POST` only).
- **Safe Error Handling**: Unhandled exceptions and validation errors return sanitized JSON without stack traces, filesystem paths, JWT secrets, or HMAC keys.
- **Health Probes**: `/health/live` (liveness) and `/health/ready` (database readiness) added alongside `/health`.
