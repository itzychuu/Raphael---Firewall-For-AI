# RAPHAEL — Final Architecture Documentation

**RAPHAEL** (*Runtime Agent Protection & Holistic Action Evaluation Layer*) enforces the core security principle:

> **The agent proposes. RAPHAEL authorizes. The executor enforces.**

---

## 1. Component Architecture (15 Components)

| # | Component | Purpose | Input | Processing | Output | Security Responsibility | Implementation File(s) |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Controlled AI Agent** | Drives bounded LLM reasoning and tool-proposal loop | User prompt, `SecurityContext`, correlation ID | Calls local Ollama (`qwen3:4b-instruct`), strips `<think>` tags, parses JSON via `parse_model_action`, strips model-injected `approved`/`confirmed` fields, enforces `DEFAULT_MAX_ITERATIONS=5` & `DEFAULT_MAX_TOOL_CALLS=5` | Structured response, `confirmation_required`, or `blocked` | Treats LLM output as untrusted; never executes tools directly | [`app/agent/agent.py`](file:///d:/RAPHAEL/app/agent/agent.py) |
| 2 | **Input Security Firewall** | Intercepts prompt injections and jailbreaks before LLM invocation | Raw user prompt string | Matches regex `INJECTION_PATTERNS` (`detect_prompt_injection`) and maps risk (`0–100`) to `Decision` via `make_decision` | `detected`, `risk`, `decision`, `matches` | Pre-LLM ingress filtering; blocks high-risk directives (`risk >= 76`) | [`app/firewall/input_firewall.py`](file:///d:/RAPHAEL/app/firewall/input_firewall.py), [`app/firewall/gateway.py`](file:///d:/RAPHAEL/app/firewall/gateway.py), [`app/firewall/policy.py`](file:///d:/RAPHAEL/app/firewall/policy.py) |
| 3 | **Central Tool Firewall** | Authoritative gatekeeper for all tool invocations | `tool_name`, `arguments`, `SecurityContext`, `session_id`, `user_intent` | Checks `ToolRegistry`, RBAC permission (`has_permission`), strict Pydantic schema (`extra="forbid"`), Phase 3 policy (`evaluate_tool_policy`), rate limits, and BRE | `ToolExecutionResult` (`ALLOW`/`MONITOR`/`CONFIRM`/`BLOCK`) | Prevents unregistered tools, schema bypass, path traversal, and unconfirmed sensitive calls | [`app/firewall/tool_firewall.py`](file:///d:/RAPHAEL/app/firewall/tool_firewall.py), [`app/models/schemas.py`](file:///d:/RAPHAEL/app/models/schemas.py) |
| 4 | **Behavioral Risk Engine (BRE)** | Detects multi-step anomalies and exfiltration chains | `tool_name`, `arguments`, `user_intent`, `session_events`, `SecurityContext` | Evaluates 7 weighted indicators (`assess_behavior`), combines with Phase 3 monotonically (`combine_decisions`) | `BehavioralAssessment` (`risk_score`, `decision`, `indicators`) | Escalates risk across turns/tools; never downgrades Phase 3 `BLOCK` or `CONFIRM` | [`app/firewall/behavioral_engine.py`](file:///d:/RAPHAEL/app/firewall/behavioral_engine.py), [`app/firewall/intent.py`](file:///d:/RAPHAEL/app/firewall/intent.py), [`app/firewall/sensitivity.py`](file:///d:/RAPHAEL/app/firewall/sensitivity.py), [`app/firewall/session_history.py`](file:///d:/RAPHAEL/app/firewall/session_history.py) |
| 5 | **Human Approval Workflow** | Manages out-of-band human confirmation lifecycle | `approval_id`, `confirmation_token`, `resolution_reason` | Transitions `PENDING → APPROVED / REJECTED / EXPIRED → EXECUTED / FAILED`; prevents non-`ADMIN` self-approval | `ApprovalRecordResponse`, `ApprovalDecisionResponse`, `ApprovalExecuteResponse` | Ensures high-impact actions require explicit human authorization | [`app/firewall/confirmation.py`](file:///d:/RAPHAEL/app/firewall/confirmation.py), [`app/main.py`](file:///d:/RAPHAEL/app/main.py) |
| 6 | **Confirmation Token Security** | Cryptographically binds approvals to exact actions | `action`, `session_id`, `user_id`, `parameters`, `expires_at` | Generates `v1.<raw_id>.<sig>` HMAC-SHA256 tokens, verifies in constant time (`hmac.compare_digest`), enforces canonical parameter hash (`canonical_action_id`) and atomic single-use | Signed token / boolean validation | Prevents token forgery, replay, cross-session/user reuse, and parameter tampering | [`app/firewall/confirmation.py`](file:///d:/RAPHAEL/app/firewall/confirmation.py) |
| 7 | **Output Firewall** | Two-point boundary for tool results (Point A) and client responses (Point B) | `content`, `SecurityContext`, `DataProvenance`, `destination` | Point A (`agent_context`) masks `RESTRICTED` secrets before LLM; Point B (`api_client`) enforces disclosure permissions & provenance | `OutputInspectionResult` (`ALLOW`/`REDACT`/`CONFIRM`/`BLOCK`) | Stops secrets from entering LLM context or leaking to unauthorized clients | [`app/firewall/output_firewall.py`](file:///d:/RAPHAEL/app/firewall/output_firewall.py) |
| 8 | **Data Loss Prevention (DLP)** | Deterministic pattern scanner for sensitive data | Text or JSON-serialized structured data | Scans for SSNs (including spaced-hyphen), PEM private keys, API keys, Bearer tokens, passwords, salaries, emails | `List[DLPFinding]` | Offline, deterministic sensitive-data detection | [`app/firewall/dlp_detector.py`](file:///d:/RAPHAEL/app/firewall/dlp_detector.py) |
| 9 | **Data Provenance & Redaction** | Tracks cumulative sensitivity and applies idempotent masking | Tool calls and `DLPFinding` spans | Elevates sensitivity (`PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`); merges overlapping spans and redacts right-to-left | `DataProvenance`, redacted text/JSON (`[REDACTED_*]`) | Prevents paraphrased/mixed confidential leaks and double-redaction | [`app/firewall/data_provenance.py`](file:///d:/RAPHAEL/app/firewall/data_provenance.py), [`app/firewall/redaction.py`](file:///d:/RAPHAEL/app/firewall/redaction.py) |
| 10 | **Audit Logging** | Records all security, auth, approval, tool, and DLP events | `AuditEventType`, `policy_decision`, `outcome`, `details` | Masks secrets via `mask_sensitive_data`, appends to bounded ring buffer (`MAX_AUDIT_LOG_SIZE=1000`), logs JSON, persists to SQLite | `AuditEvent` | Non-repudiation and masked security observability | [`app/firewall/audit.py`](file:///d:/RAPHAEL/app/firewall/audit.py) |
| 11 | **Rate Limiting** | Enforces sliding-window request, tool, and cooldown limits | Client IP, `session_id`, `is_sensitive` | Thread-safe deques with injectable clock (`time_provider`); triggers cooldown after repeated denials | `RateLimitResult` (`allowed`, `retry_after`, HTTP `429`) | Mitigates abuse, enumeration, and brute-force loops | [`app/firewall/rate_limiter.py`](file:///d:/RAPHAEL/app/firewall/rate_limiter.py) |
| 12 | **Authentication & JWT Validation** | Verifies caller identity via signed HS256 JWTs | `Authorization: Bearer <token>` | Uses `PyJWT` to validate signature, `exp`, `iss`, `aud`, `sub`, `role`; rejects `dev` fallback in `production` | `AuthenticatedIdentity` or HTTP `401` | Prevents anonymous access in `jwt`/`production` and request-body impersonation | [`app/security/auth.py`](file:///d:/RAPHAEL/app/security/auth.py), [`app/config.py`](file:///d:/RAPHAEL/app/config.py) |
| 13 | **Role-Based Access Control (RBAC)** | Enforces least-privilege role permissions | `AuthenticatedIdentity`, required permission string | Maps `USER`, `OPERATOR`, `ADMIN` to explicit permissions (`ROLE_PERMISSIONS`) | Pass or HTTP `403` + `AUTHZ_FAILURE` | Separates user, operator, and admin privileges | [`app/security/rbac.py`](file:///d:/RAPHAEL/app/security/rbac.py) |
| 14 | **Database & Persistence Layer** | Persists audit events, session history, and approvals | Event/approval dictionaries | Thread-safe SQLite WAL (`PRAGMA busy_timeout=5000`, `schema_version=1`), atomic `transition_approval_status` | Persisted rows / boolean status | Survives restarts; prevents post-restart replay and race conditions | [`app/database/storage.py`](file:///d:/RAPHAEL/app/database/storage.py) |
| 15 | **FastAPI Application Layer** | Exposes REST gateway, middleware, and health probes | HTTP requests | Enforces `RAPHAEL_MAX_REQUEST_BYTES` (`413`), security headers, CORS, validation (`422`), startup config check | JSON API responses | Single hardened ingress/egress boundary | [`app/main.py`](file:///d:/RAPHAEL/app/main.py) |

---

## 2. Architecture & Workflow Diagrams (Mermaid)

### A. Overall RAPHAEL Architecture
```mermaid
flowchart LR
    Client["Client / Operator"] --> API["FastAPI Gateway + Middleware (Size Limit, Headers, CORS)"]
    API --> Auth["JWT Auth & RBAC"]
    Auth --> RL["Sliding-Window Rate Limiter"]
    RL --> InFW["Input Security Firewall"]
    InFW -->|ALLOW / MONITOR| Agent["Controlled AI Agent (Ollama qwen3:4b-instruct)"]
    InFW -->|BLOCK / CONFIRM| Deny["Safe Denial / Hold Response"]
    Agent -->|Proposes Tool Call| ToolFW["Central Tool Firewall (Registry, RBAC, Pydantic)"]
    ToolFW --> BRE["Behavioral Risk Engine + Session History"]
    BRE -->|CONFIRM| Approval["Human Approval + HMAC-SHA256 Tokens"]
    BRE -->|BLOCK| Deny
    BRE -->|ALLOW / MONITOR| Tools["Mock-Only Tools (Calc, Search, DB, File, Email)"]
    Tools --> PointA["Output Firewall Point A (agent_context DLP)"]
    PointA --> Agent
    Agent -->|Final Answer| PointB["Output Firewall Point B (api_client DLP + Provenance)"]
    PointB --> Client
    ToolFW -.-> Audit["Audit Logger + SQLite WAL"]
    BRE -.-> Audit
    Approval -.-> Audit
    PointB -.-> Audit
```

### B. Complete Request Processing Workflow
```mermaid
sequenceDiagram
    participant C as Client
    participant G as FastAPI + Auth/RBAC
    participant IF as Input Firewall
    participant A as Agent Loop
    participant TF as Tool Firewall + BRE
    participant OF as Output Firewall (A & B)
    C->>G: POST /chat (Bearer JWT, message)
    G->>G: Size limit, JWT verify, RBAC, Rate limit
    G->>IF: inspect_input(message)
    alt BLOCK or CONFIRM
        IF-->>C: Return blocked / confirmation_required
    else ALLOW / MONITOR
        G->>A: run_agent_loop(security_context)
        A->>TF: execute_tool(tool, args)
        alt Tool CONFIRM or BLOCK
            TF-->>C: Halt loop (pending approval or blocked)
        else Tool ALLOW / MONITOR
            TF->>OF: Point A inspect_output(agent_context)
            OF-->>A: Redacted/clean tool result
            A->>OF: Point B inspect_output(api_client, provenance)
            OF-->>C: Safe/redacted response
        end
    end
```

### C. Input Firewall and Tool Authorization Workflow
```mermaid
flowchart TD
    Req["User Prompt"] --> InFW["Input Firewall (Regex Injection Scan)"]
    InFW -->|Risk >= 76| BlockIn["BLOCK"]
    InFW -->|Risk 0-50| Agent["Agent Proposes Tool Call"]
    Agent --> Reg{"In ToolRegistry?"}
    Reg -->|No| BlockT["BLOCK (Unknown Tool)"]
    Reg -->|Yes| Perm{"RBAC Permission?"}
    Perm -->|No| BlockP["BLOCK (Unauthorized)"]
    Perm -->|Yes| Schema{"Pydantic Schema Valid?"}
    Schema -->|No| BlockS["BLOCK (Validation Error)"]
    Schema -->|Yes| P3["Phase 3 Policy + BRE"]
```

### D. Behavioral Risk Evaluation Workflow
```mermaid
flowchart TD
    ToolReq["Validated Tool Call"] --> Hist["Load Session History (SQLite / Memory)"]
    Hist --> Intent["Classify User Intent & Resource Sensitivity"]
    Intent --> Ind["Score 7 Indicators (Scope, Sensitivity, Data Movement, Denials, Untrusted Chain, Unusual Chain, Volume)"]
    Ind --> Comb["combine_decisions(Phase 3, BRE)"]
    Comb --> Inv{"Phase 3 BLOCK or CONFIRM?"}
    Inv -->|Yes| Preserve["Monotonic Invariant: Never Downgrade"]
    Inv -->|No| Final["Most Restrictive Decision Wins"]
```

### E. Human Approval and HMAC Confirmation Workflow
```mermaid
stateDiagram-v2
    [*] --> PROPOSED: Agent proposes sensitive tool
    PROPOSED --> PENDING: create_confirmation_challenge()
    PENDING --> APPROVED: POST /approvals/{id}/approve (OPERATOR/ADMIN, not self)
    PENDING --> REJECTED: POST /approvals/{id}/reject (Token revoked)
    PENDING --> EXPIRED: Clock > expires_at
    APPROVED --> CONSUMED: Atomic DB transition (WHERE status='APPROVED')
    CONSUMED --> EXECUTED: Mock tool succeeds + Point A DLP
    CONSUMED --> FAILED: Execution/policy error
```

### F. Output Firewall and DLP Workflow
```mermaid
flowchart LR
    Out["Candidate Content"] --> Scan["DLP Scanner (SSN, Key, Password, PEM, Salary, Email)"]
    Scan --> Prov["Elevate DataProvenance (PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED)"]
    Prov --> Dest{"Destination?"}
    Dest -->|agent_context| PointA["Redact RESTRICTED secrets before LLM"]
    Dest -->|api_client| PointB{"Has disclose:* permission?"}
    PointB -->|No + Regex Match| Redact["REDACT (Right-to-Left Idempotent)"]
    PointB -->|No + Confidential Provenance| Confirm["CONFIRM (Paraphrase Gate)"]
    PointB -->|No + Restricted Provenance| Block["BLOCK"]
    PointB -->|Yes| Allow["ALLOW"]
```

### G. Authentication and Authorization Workflow
```mermaid
flowchart TD
    HTTP["Incoming HTTP Request"] --> HasAuth{"Authorization: Bearer?"}
    HasAuth -->|Yes| Decode["PyJWT Decode (Sig, exp, iss, aud, sub, role)"]
    Decode -->|Invalid| F401["401 Unauthorized + AUTH_FAILURE Audit"]
    Decode -->|Valid| Id["AuthenticatedIdentity (user_id, role, permissions)"]
    HasAuth -->|No| DevCheck{"ENV != production AND AUTH_MODE == dev?"}
    DevCheck -->|Yes| DevId["Dev Fallback (default_user, OPERATOR)"]
    DevCheck -->|No| F401
    Id --> RBAC["require_permission(identity, perm)"]
    DevId --> RBAC
    RBAC -->|Denied| F403["403 Forbidden + AUTHZ_FAILURE Audit"]
    RBAC -->|Granted| Endpoint["Execute Endpoint Handler"]
```
