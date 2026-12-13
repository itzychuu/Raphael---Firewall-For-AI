# RAPHAEL — Complete System Workflow

This document traces the complete 18-step lifecycle of a client request through RAPHAEL, including all conditional enforcement branches (`BLOCK`, `MONITOR`, `CONFIRM`, `ALLOW`).

## End-to-End Request Lifecycle

1. **Client Submits Request**: Client sends an HTTP request (e.g., `POST /chat`) with JSON payload (`message`, optional `correlation_id`, optional `confirmation_token`) and `Authorization: Bearer <JWT>` header.
2. **Ingress Size & Header Enforcement**: FastAPI middleware checks `Content-Length` and body size against `RAPHAEL_MAX_REQUEST_BYTES` (`65536` bytes), rejecting oversized payloads with HTTP `413`, and attaches security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control`, `Referrer-Policy`).
3. **API Authentication (`authenticate_request`)**:
   - In `jwt` or `production` mode, `PyJWT` validates signature, `exp`, `iss`, `aud`, `sub`, and `role`. Invalid/missing tokens return HTTP `401` and log `AuditEventType.AUTH_FAILURE`.
   - In `development` + `dev` mode without a header, an explicit `default_user` (`OPERATOR`) fallback is used.
4. **RBAC Permission Check (`require_permission`)**: Verifies the authenticated role holds `chat:execute` (or the endpoint's required permission). Missing permission returns HTTP `403` and logs `AuditEventType.AUTHZ_FAILURE`.
5. **Rate Limiting (`RateLimiter`)**: Checks sliding-window request limits and denied-action cooldowns. Exceeded limits return HTTP `429` with `Retry-After` and log `RATE_LIMIT_EXCEEDED`.
6. **Input Firewall (`inspect_input`)**:
   - **Branch `BLOCK` (`risk >= 76`)**: Request terminates immediately with `status="blocked"`, `decision="BLOCK"`, and `INPUT_BLOCKED` audit event. LLM is never called.
   - **Branch `CONFIRM` (`risk 51–75`)**: Request terminates with `status="confirmation_required"`, `decision="CONFIRM"`.
   - **Branch `ALLOW`/`MONITOR` (`risk 0–50`)**: Proceeds to agent loop.
7. **Confirmation Token Validation (If Provided)**: Validates `confirmation_token` against `validate_and_consume_challenge` (signature, expiry, session, `user_id`, exact parameters, non-revoked, single-use). Client-supplied `confirmed_actions` are ignored and logged as `SECURITY_ERROR`.
8. **Agent Loop (`run_agent_loop`)**: Classifies `UserIntent`, records `USER_REQUEST` in `SessionHistoryManager`, and calls Ollama (`qwen3:4b-instruct`). `parse_model_action` strips `<think>` tags and untrusted `approved`/`confirmed` fields, failing closed on malformed or ambiguous JSON.
9. **Tool Firewall Validation (`execute_tool`)**:
   - Verifies tool exists in `ToolRegistry` (`BLOCK` if unknown).
   - Verifies `SecurityContext.has_permission` (`BLOCK` if unauthorized).
   - Validates arguments against strict Pydantic `extra="forbid"` schemas (`BLOCK` on validation error or path traversal).
   - Checks tool/sensitive rate limits (`BLOCK` if exceeded).
10. **Behavioral Risk Engine (`assess_behavior`)**: Evaluates 7 indicators across session history and combines with Phase 3 via `combine_decisions` (monotonically preserving Phase 3 `BLOCK` and `CONFIRM`).
11. **Policy Decision Branching**:
    - **`BLOCK`**: Logs `TOOL_BLOCKED`, records `TOOL_DENIED` + `rate_limiter.record_denied_action`, halts tool execution.
    - **`CONFIRM`**: Calls `create_confirmation_challenge()` (persists `PENDING` approval in SQLite, logs `APPROVAL_CREATED`), halts agent loop immediately, returns `confirmation_required`.
    - **`ALLOW` / `MONITOR`**: Proceeds to execute the registered mock tool.
12. **Human Approval Workflow (Out-of-Band)**:
    - Reviewer inspects `GET /approvals/pending` or `GET /approvals/{id}` (parameters masked, `confirmation_token` never exposed).
    - `OPERATOR` or `ADMIN` (never self-approving unless `ADMIN`) calls `POST /approvals/{id}/approve` (extends TTL, issues signed token) or `POST /approvals/{id}/reject` (revokes token).
    - Execution via `POST /approvals/{id}/execute` enforces mandatory token verification, anti-impersonation, atomic DB `APPROVED → CONSUMED` transition, pre-execution permission/schema/policy re-check, and transitions to `EXECUTED` (or `FAILED`).
13. **Mock Tool Execution**: Executes strictly local mock tool (`calculator`, `web_search`, `database_read`, `file_read`, `send_email` returning `simulated: True`).
14. **Point A DLP (`destination="agent_context"`)**: Scans tool output before it enters LLM context; `RESTRICTED` secrets (SSNs, API keys, passwords, PEM keys) are masked with `[REDACTED_*]`.
15. **Agent Final Answer**: Agent reasons over sanitized tool output and emits `final_answer`.
16. **Point B Output Firewall (`destination="api_client"`)**: Elevates cumulative `DataProvenance`, scans for DLP findings, and enforces disclosure policy:
    - **`BLOCK`**: Unredacted `RESTRICTED` provenance without `disclose:restricted` returns safe denial text.
    - **`CONFIRM`**: `CONFIDENTIAL` provenance without `disclose:confidential` holds output for confirmation.
    - **`REDACT`**: Replaces sensitive spans right-to-left idempotently.
    - **`ALLOW`**: Releases authorized output.
17. **Client Response**: Returns sanitized `ChatResponse` (tool arguments also DLP-redacted).
18. **Audit Persistence**: All security events (`AuditEvent`) and behavioral events (`BehavioralEvent`) are persisted to SQLite WAL with sensitive values masked.
