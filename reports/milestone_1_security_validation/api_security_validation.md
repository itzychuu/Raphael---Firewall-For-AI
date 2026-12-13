# RAPHAEL — API Security Validation Report (Stage C)

## Endpoints Validated
- `POST /chat`
- `POST /inspect`
- `POST /inspect-output`
- `GET /approvals/pending`
- `GET /approvals/{approval_id}`
- `POST /approvals/{approval_id}/approve`
- `POST /approvals/{approval_id}/reject`
- `POST /approvals/{approval_id}/execute`
- `GET /behavior/session/{session_id}`

## Security Controls Verified

1. **Untrusted `confirmed_actions` Rejected**: `test_api_chat_client_supplied_confirmed_actions_cannot_bypass` confirms client-supplied `["send_email", "*"]` cannot bypass confirmation.
2. **Unapproved / Rejected / Expired Actions Blocked**: `POST /approvals/{id}/execute` enforces `status == APPROVED` and returns HTTP `400` for `PENDING`, `REJECTED`, or `EXPIRED` approvals.
3. **Replay Prevention**: Duplicate `POST /approvals/{id}/execute` returns HTTP `409 Conflict` and never re-invokes the tool.
4. **No Token Leakage on `GET` Endpoints**: `test_c_approval_endpoints_do_not_leak_tokens_and_enforce_rate_limits` verifies `GET /approvals/pending` and `GET /approvals/{id}` return `confirmation_token: null` even after approval.
5. **Sensitive Parameter Masking**: `test_sensitive_parameters_masked_in_approval_inspection` confirms `password` and secret fields are returned as `[REDACTED]`.
6. **Approval Endpoint Rate Limiting**: `_enforce_approval_rate_limit` enforces per-client request rate limits on all `/approvals/*` endpoints and returns HTTP `429` with `Retry-After`.
7. **Research Telemetry Fail-Closed**: `GET /behavior/session/{id}` returns `503` when `RAPHAEL_RESEARCH_TOKEN` is unset and `403` on missing/invalid tokens.
8. **Output Inspection Destination Lock**: `POST /inspect-output` ignores client-supplied `destination` and enforces `destination="api_client"`.

## Authorization Limitations (Out of Scope for Milestone 1)
- `/approvals/{id}/approve` and `/approvals/{id}/reject` currently attribute actions to `"security_officer"` without an external RBAC/JWT authentication middleware. Production deployment requires OAuth2/OIDC operator authentication.
