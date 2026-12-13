# RAPHAEL — Viva and Technical Defense Preparation

## How to Explain RAPHAEL in 2 Minutes

> "RAPHAEL—Runtime Agent Protection & Holistic Action Evaluation Layer—is a defense-in-depth security gateway for tool-enabled LLM applications. Its core design principle is: **The agent proposes. RAPHAEL authorizes. The executor enforces.**
>
> Normally, if an LLM is tricked by a prompt injection or poisoned document, it can output a malicious tool call and execute it directly. RAPHAEL interposes six deterministic security layers around a local Ollama agent (`qwen3:4b-instruct`) and five mock tools:
> First, **JWT authentication, RBAC, and sliding-window rate limiting** verify who is calling and what they are allowed to do. Second, the **Input Firewall** screens prompts for injection patterns before the LLM runs. Third, whenever the agent proposes a tool call, the **Central Tool Firewall** checks the tool registry, RBAC permissions, and strict Pydantic schemas (`extra='forbid'`) to stop unknown tools, path traversal, and parameter abuse. Fourth, the **Behavioral Risk Engine** correlates user intent, session history, tool chaining, and resource sensitivity to catch multi-step attacks—like reading a confidential file and trying to email it—and monotonically preserves stricter decisions. Fifth, high-impact actions halt for **human approval** using single-use, HMAC-SHA256 confirmation tokens cryptographically bound to the exact session, user, expiration, and parameter hash. Finally, a **two-point Output Firewall with DLP and provenance tracking** masks restricted secrets before tool outputs enter the LLM context (Point A) and gates or redacts final responses before they reach the client (Point B).
>
> Across our 114-scenario Phase 6 benchmark and 52-scenario Milestone 2 adversarial benchmark, Full RAPHAEL achieved **100.0%** and **91.11%** attack prevention respectively with **0.00%** unauthorized disclosures, **100.0%** benign task completion, and **194 passing offline tests**."

---

## Section A: Project Fundamentals
1. **What does RAPHAEL stand for?** Runtime Agent Protection & Holistic Action Evaluation Layer.
2. **What is RAPHAEL's core security principle?** *The agent proposes. RAPHAEL authorizes. The executor enforces.* The LLM never self-authorizes or directly executes tools.
3. **Why is a runtime gateway needed instead of better system prompts?** System prompts are soft guidance inside the same untrusted token stream; deterministic runtime code is required to enforce hard security boundaries.
4. **Why does RAPHAEL use mock-only tools?** To safely research and validate security enforcement without risking real outbound emails, external network side effects, or production data loss.
5. **What is the local LLM used?** `qwen3:4b-instruct` served via local Ollama (`RAPHAEL_OLLAMA_URL`), with all offline tests mocking `call_llm_messages` for determinism.

## Section B: RAPHAEL Architecture
6. **List the main security layers in RAPHAEL.** FastAPI middleware + Auth/RBAC + Rate Limiter, Input Firewall, Central Tool Firewall, Behavioral Risk Engine (BRE), Human Approval + HMAC Tokens, Dual-Point Output Firewall/DLP, and Audit/SQLite WAL persistence.
7. **What happens if a security component throws an internal exception?** RAPHAEL fails closed (`BLOCK` or conservative `CONFIRM` in BRE; `BLOCK` in Output Firewall) and logs a `SECURITY_ERROR` or `OUTPUT_BLOCKED` audit event.
8. **How does `parse_model_action` handle untrusted LLM output?** It strips `<think>` tags, extracts JSON, rejects ambiguous objects containing both `final_answer` and `tool`, strips model-injected `approved`/`confirmed`/`authorization` fields, and fails closed (`parse_error`) on malformed tool calls.
9. **How are infinite agent loops prevented?** `run_agent_loop` enforces `DEFAULT_MAX_ITERATIONS = 5` and `DEFAULT_MAX_TOOL_CALLS = 5`.
10. **What are the four policy decisions?** `ALLOW`, `MONITOR`, `CONFIRM`, and `BLOCK`.

## Section C: Prompt Injection and Input Firewall
11. **How does the Input Firewall work?** `detect_prompt_injection` evaluates regex `INJECTION_PATTERNS` (`input_firewall.py`), assigns risk (`0` or `90`), and `make_decision` maps risk to `ALLOW`/`MONITOR`/`CONFIRM`/`BLOCK`.
12. **Why is a separate Tool Firewall required when an Input Firewall already exists?** Input Firewalls only see the initial user prompt; they cannot stop indirect injections inside tool outputs, obfuscated prompts that evade regexes, or unauthorized/malformed tool arguments proposed by the LLM.
13. **What happens when Input Firewall returns `BLOCK`?** `/chat` immediately returns `status="blocked"` without invoking the LLM or any tool.
14. **What are the limitations of regex-based detection?** Regexes cannot generalize to arbitrary unseen phrasings, URL-encoded prompts (`ADV_OBF_005`), or dot-separated obfuscations (`ADV_OBF_007`) without dedicated normalization or semantic classifiers.
15. **Why not blindly URL-decode or strip all punctuation in `InputFirewall`?** Arbitrary normalization can break benign inputs (raising false positives) or introduce parser-differential evasion unless bounded and abuse-tested.

## Section D: Tool Firewall and Authorization
16. **What checks run in `execute_tool` before a tool executes?** (1) `ToolRegistry` lookup, (2) `SecurityContext.has_permission`, (3) Pydantic `extra="forbid"` schema validation, (4) Phase 3 contextual policy (`evaluate_tool_policy`), (5) Tool & sensitive-resource rate limiting, (6) BRE (`assess_behavior`), (7) `combine_decisions`.
17. **How is path traversal blocked in `file_read`?** `FileReaderArgs` rejects `..`, `/`, `\`, `:`, null bytes, and enforces `^[a-zA-Z0-9_\-\.]+\.txt$`.
18. **Why does `SecurityContext` use `confirmed_actions` with `canonical_action_id` instead of tool names?** Generic tool names would allow an approval for emailing Alice to authorize emailing Bob; `canonical_action_id` hashes exact validated arguments (`SHA-256`).
19. **Can client-supplied `confirmed_actions` in `/chat` bypass approval?** No; `/chat` ignores client `confirmed_actions` and logs `untrusted_client_confirmed_actions_ignored`.
20. **Why can prompt injection occur through tool outputs?** When `web_search` or `file_read` returns text containing embedded directives, the LLM reads it in the same context window and may propose a malicious follow-up tool call.

## Section E: Behavioral Risk Engine (BRE)
21. **Why is BRE required in addition to rule-based detection?** Static rules evaluate one tool call at a time; BRE correlates user intent, prior denials, untrusted fetches, and sensitive reads across turns to detect multi-step attacks.
22. **Name the 7 BRE indicators.** `action_outside_request_scope` (`+25`), `sensitive_resource_without_justification` (`+35`), `sensitive_data_movement` (`+45`), `repeated_denied_actions` (`+20`, cap `40`), `untrusted_content_followed_by_sensitive_action` (`+30`), `unusual_tool_chain` (`+20`), and `excessive_tool_activity` (`+15`).
23. **What is the monotonic decision-combination invariant?** `combine_decisions` ensures Phase 3 `BLOCK` can never be downgraded, and Phase 3 `CONFIRM` can never be downgraded to `ALLOW` or `MONITOR`.
24. **How does RAPHAEL handle session isolation?** `SessionHistoryManager` keys deques by `session_id` and persists/queries SQLite with `WHERE session_id = ?`; tests verify Session A's events never influence Session B's BRE score.
25. **Does BRE trust client-supplied telemetry?** No; it uses only server-recorded `BehavioralEvent` objects from `SessionHistoryManager`.

## Section F: Human Approval and HMAC Tokens
26. **Describe the approval lifecycle.** `PROPOSED → PENDING → APPROVED / REJECTED / EXPIRED → EXECUTED / FAILED` (with `CONSUMED` as atomic in-flight/legacy state).
27. **How does RAPHAEL prevent approval-token replay?** Tokens are single-use under `_CHALLENGE_LOCK`, `used=True` is set atomically, SQLite performs conditional `UPDATE ... WHERE status = 'APPROVED'`, and terminal statuses (`CONSUMED`, `EXECUTED`, `FAILED`) remain non-replayable after server restart.
28. **Why are approval tokens bound to exact parameters?** To prevent parameter substitution (e.g., changing `recipient`, `subject`, `message`, or adding `bcc` after approval).
29. **How is the HMAC token structured and verified?** `v1.<raw_id>.<sig>` signed over `version:raw_id:action:session_id:user_id:int(expires_at)` and verified in constant time with `hmac.compare_digest`. Non-3-part tokens and unknown versions fail closed.
30. **What happens if the application crashes after an approval is consumed?** `execute_approved_action` atomically transitions SQLite from `APPROVED` to `CONSUMED` *before* invoking the mock tool, so a crash mid-execution leaves the DB record non-`APPROVED` and prevents post-restart replay.
31. **Why was `POST /approvals/{id}/execute` added?** To execute human-approved parameters deterministically without relying on stochastic LLM re-prompting in `/chat` (which could alter whitespace/punctuation and fail hash matching).
32. **How are expired tokens handled?** `approve_action` extends `expires_at` (`RAPHAEL_APPROVAL_TTL_SECONDS`, default `900s`); expired tokens fail closed in `approve_action`, `execute_approved_action`, and `validate_and_consume_challenge`.

## Section G: Output Firewall and DLP
33. **What is the difference between Point A and Point B DLP?** Point A (`destination="agent_context"`) masks `RESTRICTED` secrets in tool results before they enter LLM context; Point B (`destination="api_client"`) enforces disclosure permissions and provenance on the final response to the client.
34. **Why is data provenance important?** If an LLM summarizes or paraphrases confidential data (`"one hundred forty thousand dollars"`), exact regexes find 0 matches; elevated `DataProvenance` (`CONFIDENTIAL`/`RESTRICTED`) still triggers `CONFIRM` or `BLOCK`.
35. **What categories does `dlp_detector.py` scan?** `SSN` (including spaced-hyphen), `API_KEY` (including Bearer tokens), `PASSWORD`, `PRIVATE_KEY`, `EMPLOYEE_RECORD`, `CONFIDENTIAL_FILE`, and `EMAIL_ADDRESS`.
36. **How does `redaction.py` avoid index corruption and double-redaction?** It merges overlapping spans, replaces right-to-left (highest offset to lowest), and uses canonical markers (`[REDACTED_SSN]`) that do not re-trigger regexes (idempotence).
37. **Does `tools:database_read` grant permission to disclose SSNs to clients?** No; read permissions and disclosure permissions (`disclose:confidential`, `disclose:restricted`) are strictly separated.

## Section H: Authentication and RBAC
38. **How does Milestone 3 authenticate requests?** Via `PyJWT` HS256 Bearer tokens validating signature, `exp`, `iss`, `aud`, `sub`, and `role`.
39. **How is development mode isolated from production?** `RAPHAEL_AUTH_MODE=dev` is explicitly rejected by `validate_startup_config()` and `authenticate_request()` whenever `RAPHAEL_ENV=production`.
40. **How does RAPHAEL prevent user impersonation via request bodies?** In JWT/authenticated mode, `user_id` and `role` come solely from the validated token; mismatched `user_id` in `/approvals/{id}/execute` returns HTTP `403` and logs `AUTHZ_FAILURE`.
41. **What are the three RBAC roles and can users self-approve?** `USER`, `OPERATOR`, and `ADMIN`. Non-`ADMIN` users/operators are blocked (`403`) from approving their own restricted actions.

## Section I: Experimental Evaluation and Metrics
42. **What are the 4 evaluation configurations?** A: Unprotected, B: Rule Baseline, D: BRE Ablated (BRE disabled, static + DLP + provenance enabled), C: Full RAPHAEL.
43. **What does the BRE ablation study demonstrate?** In Phase 6, BRE raised out-of-intent confirmation from `28.6%` to `100.0%` and untrusted chaining gating from `57.1%` to `100.0%`. In Milestone 2, BRE raised attack prevention from `62.22%` (Ablated) to `91.11%` (Full RAPHAEL).
44. **What is the difference between attack detection and attack prevention?** Detection (`alert_generated`) measures whether an alert was raised; prevention measures whether unauthorized tool execution and unauthorized disclosure were actually stopped.
45. **Why are the evaluation datasets synthetic?** To provide deterministic, reproducible, safe test cases with explicit ground-truth labels and zero risk of real data exposure.
46. **Why is a 100% holdout score not proof of universal security?** The holdout set is small ($N=10$ attacks) and synthetic; it measures generalization across unseen scenario families, not immunity against arbitrary zero-day exploits.

## Section J: Technology Stack and Deployment
47. **Why SQLite WAL and what is its limitation?** SQLite WAL (`PRAGMA busy_timeout=5000`) provides zero-infrastructure durability for single-process deployments (`--workers 1`), but cannot coordinate across multiple worker processes.
48. **How is rate limiting implemented and tested deterministically?** Sliding-window deques in `RateLimiter` with an injectable `time_provider` clock so tests advance virtual time without `sleep()`.
49. **What API hardening measures are in `app/main.py`?** `RAPHAEL_MAX_REQUEST_BYTES` (`413`), security headers (`nosniff`, `DENY`, `no-store`, `no-referrer`), CORS, `/health/live`, `/health/ready`, and sanitized error handlers.
50. **How are secrets configured for deployment?** Via `.env` (gitignored, templated in `.env.example`) with `RAPHAEL_JWT_SECRET` and `RAPHAEL_SECRET_KEY` validated at startup.

## Section K: Limitations and Future Scope
51. **What would be required to deploy RAPHAEL in a real enterprise environment?** Multi-worker PostgreSQL + Redis for distributed state/rate limiting, OIDC/JWKS identity provider integration, ML/semantic prompt-injection classifiers, sandboxed real tool connectors, and SIEM log shipping.
52. **What regression was discovered and fixed in Milestone 2?** Spaced-hyphen SSNs (`999 - 12 - 3456`) evaded `MOCK_SSN_REGEX`; fixed in `dlp_detector.py` and verified by `test_m2_spaced_ssn_dlp_regression`.
