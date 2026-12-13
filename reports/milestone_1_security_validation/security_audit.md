# RAPHAEL — Milestone 1 Security Audit Report

## 1. Repository Audit Summary

An independent security audit of the RAPHAEL runtime security gateway was performed across the FastAPI layer, controlled agent loop, Input Firewall, Central Tool Firewall, Behavioral Risk Engine (BRE), Output Firewall / DLP, human approval & HMAC confirmation-token engine, rate limiter, and SQLite WAL persistence layer.

All five registered tools (`calculator`, `web_search`, `database_read`, `file_read`, `send_email`) were verified to be mock-only local implementations with zero external SMTP or network side effects.

---

## 2. Architecture & Trust Boundaries

1. **Client ➔ FastAPI Gateway (`app/main.py`)**: Untrusted HTTP boundary. Enforces Pydantic input validation, sliding-window rate limiting, and server-side token validation. Client-supplied `confirmed_actions` are ignored and logged as `SECURITY_ERROR`.
2. **Input Firewall (`app/firewall/input_firewall.py`, `app/firewall/gateway.py`)**: Screens user prompts for injection/jailbreak patterns before LLM invocation.
3. **LLM Agent Loop (`app/agent/agent.py`)**: Untrusted proposal boundary. `parse_model_action` strips model-injected `approved`/`confirmed`/`authorization` fields, rejects ambiguous `final_answer` + `tool` payloads, and enforces `DEFAULT_MAX_ITERATIONS = 5` and `DEFAULT_MAX_TOOL_CALLS = 5`.
4. **Central Tool Firewall & BRE (`app/firewall/tool_firewall.py`, `app/firewall/behavioral_engine.py`)**: Authoritative enforcement boundary. Validates registry membership, least-privilege permissions, strict Pydantic schemas (`extra="forbid"`), static/contextual policies, rate limits, and cross-stage behavioral indicators with monotonic decision combination (`BLOCK` and `CONFIRM` cannot be downgraded).
5. **Human Approval & Token Engine (`app/firewall/confirmation.py`)**: Enforces `PROPOSED → PENDING → APPROVED / REJECTED / EXPIRED → EXECUTED / FAILED` with HMAC-SHA256 tokens bound to action, session, user, expiration, and canonical parameter hash.
6. **Output Firewall & DLP (`app/firewall/output_firewall.py`, `app/firewall/dlp_detector.py`, `app/firewall/redaction.py`)**: Enforces Point A (`agent_context`) secret masking before LLM reasoning and Point B (`api_client`) provenance-aware disclosure gating.
7. **Persistence & Audit (`app/database/storage.py`, `app/firewall/audit.py`)**: Thread-safe SQLite WAL storage with sensitive-data masking (`mask_sensitive_data`).

---

## 3. Security Audit Checklist

| Component | Existing Protection | Test Coverage | Identified Weakness |
| :--- | :--- | :--- | :--- |
| **Input Firewall** | Regex injection detection + risk scoring (`ALLOW`/`CONFIRM`/`BLOCK`) | `test_input_firewall.py`, `test_api.py` | Regex-only detection; obfuscated zero-day injections not covered (documented). |
| **Agent Loop & Parser** | JSON extraction, strips `approved`/`confirmed`, fails closed on ambiguous JSON | `test_agent_loop.py`, `test_milestone1_security_validation.py` | None found in parser/loop boundaries. |
| **Central Tool Firewall** | Registry, RBAC, `extra="forbid"` Pydantic schemas, path traversal block | `test_tool_firewall.py`, `test_milestone1_security_validation.py` | None found in tool boundary. |
| **Behavioral Risk Engine** | 7 weighted indicators, session isolation, monotonic combination | `test_behavioral_engine.py`, `test_milestone1_security_validation.py` | Relies on server-side `SessionHistoryManager`; single-process scope. |
| **Output Firewall & DLP** | Point A & B inspection, provenance elevation, idempotent redaction | `test_output_firewall.py`, `test_milestone1_security_validation.py` | Regex DLP cannot catch arbitrary encoded/paraphrased text without provenance (documented). |
| **Confirmation & Approval Engine** | HMAC-SHA256 tokens, `_CHALLENGE_LOCK`, canonical param binding | `test_approval_workflow.py`, `test_identity_tokens.py`, `test_milestone1_security_validation.py` | **5 weaknesses found & fixed** (see Section 4). |
| **FastAPI Approval Endpoints** | Pending/get/approve/reject/execute endpoints | `test_approval_workflow.py`, `test_milestone1_security_validation.py` | **2 weaknesses found & fixed** (token exposure on `GET`, missing rate limits). |
| **SQLite Persistence & Audit** | WAL mode, masked audit logs, startup pruning | `test_persistence.py`, `test_milestone1_security_validation.py` | **1 weakness found & fixed** (non-atomic pre-execution DB transition). |

---

## 4. Identified Vulnerabilities & Remediation Status

| ID | Severity | Component | Vulnerability | Remediation Status |
| :--- | :---: | :--- | :--- | :--- |
| **V1** | **HIGH** | `confirmation.py` | **Replay of `EXECUTED`/`FAILED` approvals after restart**: `validate_and_consume_challenge` and `get_challenge_info` only checked `status == CONSUMED` when restoring from SQLite, allowing `EXECUTED` tokens to replay after cache clear/restart. | **Fixed** — Terminal statuses (`CONSUMED`, `EXECUTED`, `FAILED`) now restore `used=True`, and `REJECTED`/`EXPIRED` restore `revoked=True`. |
| **V2** | **HIGH** | `confirmation.py` | **Tokenless execution in `execute_approved_action`**: `if confirmation_token:` skipped verification when `confirmation_token` was `None` or empty, and never checked `_REVOKED_TOKENS` or `_verify_token_signature`. | **Fixed** — `confirmation_token` is now mandatory for `APPROVED` execution; revocation and HMAC signature are verified. |
| **V3** | **HIGH** | `confirmation.py` | **User-binding bypass**: `validate_and_consume_challenge` skipped `user_id` check when `user_id=None`, and `execute_approved_action` accepted a mismatched `user_id` without rejecting. | **Fixed** — Bound `user_id` is strictly enforced in both functions; `/chat` passes `"default_user"`. |
| **V4** | **HIGH** | `confirmation.py` | **Fail-open signature check**: `_verify_token_signature` returned `True` for tokens without 3 `.`-separated parts and did not validate key version. | **Fixed** — Non-3-part tokens and unknown versions now fail closed (`False`). |
| **V5** | **MEDIUM** | `main.py` | **Token exposure on `GET /approvals/pending` and `GET /approvals/{id}`**: Returned `confirmation_token` when `status == APPROVED`. | **Fixed** — `GET` endpoints always return `confirmation_token=None`. |
| **V6** | **MEDIUM** | `main.py` | **Missing rate limiting on `/approvals/*`**: Approval endpoints lacked `rate_limiter.check_request_rate`. | **Fixed** — Added `_enforce_approval_rate_limit` returning HTTP `429` with `Retry-After`. |
| **V7** | **MEDIUM** | `storage.py` / `confirmation.py` | **Pre-execution crash window**: DB status remained `APPROVED` until after `reg.func` finished. | **Fixed** — Added atomic `transition_approval_status` (`APPROVED → CONSUMED`) before tool execution, then `EXECUTED`/`FAILED`. |
| **V8** | **LOW** | `confirmation.py` | **Non-injectable clock**: Direct `time.time()` calls prevented deterministic expiration tests. | **Fixed** — Added `set_time_provider()` and `_now()`. |
