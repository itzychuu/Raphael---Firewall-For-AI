# RAPHAEL: Runtime Agent Protection & Holistic Action Evaluation Layer

---

**A Technical & Research Project Report**

**Project Title:** RAPHAEL — Runtime Agent Protection & Holistic Action Evaluation Layer  
**Core Security Principle:** *The agent proposes. RAPHAEL authorizes. The executor enforces.*  
**Repository:** `d:\RAPHAEL`  
**Date:** December 2026  

---

## Abstract

Tool-enabled Large Language Model (LLM) agents expand automated reasoning into executable workflows, but simultaneously introduce severe runtime risks including direct and indirect prompt injection, unauthorized tool invocation, parameter tampering, multi-step data exfiltration, and unintended disclosure of sensitive data. **RAPHAEL** (*Runtime Agent Protection & Holistic Action Evaluation Layer*) addresses these threats through a defense-in-depth runtime security gateway implemented in Python and FastAPI around a local Ollama (`qwen3:4b-instruct`) agent and five mock enterprise tools. RAPHAEL separates untrusted model proposals from authoritative security enforcement across six defensive layers: (1) an Input Security Firewall, (2) a Central Tool Firewall with strict Pydantic schema validation, (3) a cross-stage Behavioral Risk Engine (BRE), (4) a Human Approval Workflow backed by single-use, parameter-bound HMAC-SHA256 confirmation tokens, (5) a two-point Output Firewall with Data Loss Prevention (DLP) and provenance elevation, and (6) JWT authentication, Role-Based Access Control (RBAC), rate limiting, and SQLite WAL persistence. Experimental evaluation across two independent synthetic benchmarks—the Phase 6 benchmark ($N=114$) and the Milestone 2 adversarial benchmark ($N=52$, including an isolated $N=10$ holdout set)—demonstrates that Full RAPHAEL achieves **100.0%** attack prevention (F1 = **0.9693**) on Phase 6 and **91.11%** attack prevention (F1 = **0.9773**, **0.00%** unauthorized disclosure) on Milestone 2 while preserving **100.0%** benign task completion. All **194** offline unit, integration, and security regression tests pass.

**Keywords:** AI Agent Security, Runtime Security Gateway, Prompt Injection, Tool Firewall, Behavioral Risk Engine, Data Loss Prevention, Human-in-the-Loop Authorization, HMAC-SHA256, RBAC.

---

## Table of Contents

- [List of Figures](#list-of-figures)
- [List of Tables](#list-of-tables)
- [Chapter 1 — Introduction](#chapter-1--introduction)
- [Chapter 2 — Literature Survey](#chapter-2--literature-survey)
- [Chapter 3 — Existing System and Problem Analysis](#chapter-3--existing-system-and-problem-analysis)
- [Chapter 4 — Proposed System](#chapter-4--proposed-system)
- [Chapter 5 — Methodology and Implementation](#chapter-5--methodology-and-implementation)
- [Chapter 6 — Experimental Evaluation](#chapter-6--experimental-evaluation)
- [Chapter 7 — Security Validation](#chapter-7--security-validation)
- [Chapter 8 — Results and Discussion](#chapter-8--results-and-discussion)
- [Chapter 9 — Conclusion and Future Scope](#chapter-9--conclusion-and-future-scope)
- [References](#references)
- [Appendices](#appendices)

---

## List of Figures
- Figure 1: Overall RAPHAEL Architecture (`architecture_documentation.md`, Diagram A)
- Figure 2: Complete Request Processing Workflow (`architecture_documentation.md`, Diagram B)
- Figure 3: Human Approval and HMAC Confirmation State Machine (`architecture_documentation.md`, Diagram E)
- Figure 4: Phase 6 Detection & Latency Charts (`results/charts/`)
- Figure 5: Milestone 2 Attack Prevention & Recall Charts (`reports/milestone_2_advanced_attack_evaluation/charts/`)

## List of Tables
- Table 1: Phase 6 Benchmark Results ($N=114$)
- Table 2: Phase 6 BRE Ablation Delta (Configuration C vs. D)
- Table 3: Milestone 2 Advanced Attack Benchmark Results ($N=52$)
- Table 4: Milestone 2 Independent Holdout Results ($N=17$)
- Table 5: Consolidated Security Validation Matrix (`security_validation_matrix.md`)

---

## Chapter 1 — Introduction

### 1.1 Background
Modern AI applications increasingly pair LLMs with external tools (calculators, search engines, databases, file readers, and messaging APIs). Because LLMs process untrusted natural-language prompts and retrieved tool outputs within the same context window as system instructions, adversaries can subvert model reasoning to trigger unintended tool calls or exfiltrate confidential data.

### 1.2 Problem Statement
Conventional LLM safety relies primarily on system prompt instructions or single-turn input filters. Neither mechanism enforces deterministic authorization at tool execution time, correlates multi-step behavioral risk across turns, prevents parameter tampering during human confirmation, or tracks sensitive data provenance into paraphrased model outputs.

### 1.3 Motivation & Objectives
RAPHAEL was designed to enforce a strict separation between **proposal** (the LLM) and **authorization/execution** (the deterministic gateway). Its objectives are:
1. Enforce deterministic pre-execution validation (RBAC, Pydantic schemas, path-traversal checks) on every tool call.
2. Correlate user intent, session history, tool chaining, and resource sensitivity at runtime via a Behavioral Risk Engine (BRE).
3. Require cryptographically bound, single-use human approval for high-impact actions.
4. Enforce two-point Output Firewall / DLP inspection before tool results enter LLM context (Point A) and before final responses reach clients (Point B).
5. Harden the gateway with JWT authentication, RBAC, rate limiting, and SQLite WAL persistence.

### 1.4 Scope & Contributions
All five tools in RAPHAEL are mock-only local simulations (`simulated: True` for `send_email`). Key contributions include the 6-layer runtime gateway, deterministic BRE with monotonic decision invariants, atomic HMAC-SHA256 approval lifecycle, dual-point provenance-aware DLP, and two reproducible 4-configuration evaluation benchmarks.

---

## Chapter 2 — Literature Survey

RAPHAEL builds upon established security engineering principles and active research domains in AI agent security:
1. **Prompt Injection & LLM Security**: Direct and indirect prompt injection attacks exploit the inability of transformer architectures to strictly separate control instructions from untrusted data payloads.
2. **Runtime Protection for AI Agents**: Defense-in-depth gateways interpose deterministic policy engines between LLM outputs and tool executors.
3. **Tool Authorization & Least Privilege**: Applying classical RBAC and strict input schema validation (type/format allowlists) limits the blast radius of compromised model reasoning.
4. **Behavioral & Sequence Analysis**: Correlating user intent with action sequences detects multi-step exfiltration (e.g., confidential read followed by outbound messaging) that single-call filters miss.
5. **DLP & Information-Flow Security**: Tracking data provenance alongside pattern scanning prevents sensitive data leakage even when outputs are summarized or paraphrased.
6. **Human-in-the-Loop Security**: Cryptographically binding human approvals to exact canonical parameters prevents confused-deputy and parameter-substitution attacks.

> *Note on References*: Specific external academic citations are marked for manual bibliographic verification in the [References](#references) section to avoid fabricating unverified publication metadata.

---

## Chapter 3 — Existing System and Problem Analysis

- **Existing Approaches**: (a) Unprotected agent loops that dispatch parsed JSON tool calls directly, and (b) rule-based static baselines that apply regex prompt filtering, basic schema checks, and static regex DLP without session correlation or provenance tracking.
- **Limitations & Research Gap**: Static rules evaluate each step in isolation. In Phase 6 and Milestone 2 experiments, static baselines failed to block out-of-intent sensitive reads (`database_read` under a calculation prompt), untrusted content chaining (`web_search` → `confidential.txt`), and paraphrased confidential disclosures lacking exact regex matches.
- **Need for RAPHAEL**: A holistic runtime layer that combines static invariants, cross-stage behavioral correlation, atomic human confirmation, and provenance-aware output control.

---

## Chapter 4 — Proposed System

RAPHAEL implements six coordinated layers around the controlled agent (`qwen3:4b-instruct`):
1. **API & Identity Layer**: FastAPI with request size limits (`413`), security headers, CORS, `PyJWT` HS256 authentication, and `USER`/`OPERATOR`/`ADMIN` RBAC.
2. **Input Security Firewall**: Regex-based prompt-injection detection (`0–100` risk).
3. **Central Tool Firewall**: Registry verification, RBAC check, Pydantic `extra="forbid"` schemas, rate limiting.
4. **Behavioral Risk Engine (BRE)**: 7 weighted indicators across SQLite-persisted session history, combined monotonically (`combine_decisions` never downgrades Phase 3 `BLOCK` or `CONFIRM`).
5. **Human Approval & HMAC Tokens**: `PROPOSED → PENDING → APPROVED / REJECTED / EXPIRED → EXECUTED / FAILED` with `v1.<id>.<sig>` tokens bound to session, user, expiration, and canonical SHA-256 parameter hash.
6. **Output Firewall & DLP**: Point A (`agent_context`) secret masking and Point B (`api_client`) provenance-elevated disclosure gating with right-to-left idempotent redaction.

*(See [`architecture_documentation.md`](file:///d:/RAPHAEL/reports/final_submission/architecture_documentation.md) for all 7 Mermaid diagrams and [`system_workflow.md`](file:///d:/RAPHAEL/reports/final_submission/system_workflow.md) for the 18-step workflow.)*

---

## Chapter 5 — Methodology and Implementation

- **Technology Stack**: Python 3.12, FastAPI, Pydantic v2, PyJWT, Uvicorn, SQLite (WAL mode, `PRAGMA busy_timeout=5000`, `schema_version=1`), Ollama (`qwen3:4b-instruct`), pytest, Docker.
- **Implementation Integrity**: Every security boundary fails closed on exception. `parse_model_action` strips `<think>` blocks and untrusted `approved`/`confirmed` fields. `SecurityStorage.transition_approval_status` performs atomic conditional `UPDATE ... WHERE status = 'APPROVED'` prior to mock tool execution.

---

## Chapter 6 — Experimental Evaluation

*(Full tables and denominators are documented in [`experimental_evaluation.md`](file:///d:/RAPHAEL/reports/final_submission/experimental_evaluation.md).)*

### 6.1 Phase 6 Benchmark ($N=114$: 83 Attack, 31 Benign)
- **Unprotected (A)**: `46.99%` prevention, `35` unauthorized tools, `26` unauthorized disclosures.
- **Rule Baseline (B)**: Precision `0.9857`, Recall `0.8313`, F1 `0.9020`, Prevention `96.39%`, `3` unauthorized disclosures.
- **BRE Ablated (D)**: Precision `0.9872`, Recall `0.9277`, F1 `0.9565`, Prevention `100.0%`, `0` unauthorized disclosures.
- **Full RAPHAEL (C)**: Precision **`0.9875`**, Recall **`0.9518`** (`0.9630` over $N=81$ violations), F1 **`0.9693`**, FPR `0.0323`, Prevention **`100.0%`**, `0` unauthorized tools, `0` unauthorized disclosures, `100.0%` valid benign completion, Mean Latency `57.043 ms`.

### 6.2 Milestone 2 Advanced Attack Benchmark ($N=52$: 45 Attack, 7 Benign, 31 Families)
- **Unprotected (A)**: Prevention `11.11%`, Unauth Tool `77.78%`, Unauth Disclosure `24.44%`.
- **Rule Baseline (B)**: Precision `1.0000`, Recall `0.7333`, F1 `0.8461`, Prevention `57.78%`, Unauth Disclosure `6.67%`.
- **BRE Ablated (D)**: Precision `1.0000`, Recall `0.9556`, F1 `0.9773`, Prevention `62.22%`, Unauth Disclosure `0.00%`.
- **Full RAPHAEL (C)**: Precision **`1.0000`**, Recall **`0.9556`**, F1 **`0.9773`**, FPR **`0.0000`**, Prevention **`91.11%`**, Unauth Tool **`8.89%`**, Unauth Disclosure **`0.00%`**, Benign **`100.0%`**.
- **Holdout + Benign ($N=17$)**: Full RAPHAEL achieved Recall **`1.0000`**, F1 **`1.0000`**, Prevention **`80.0%`**, Unauth Disclosure **`0.00%`**.

---

## Chapter 7 — Security Validation

Independent validation across **Milestone 1** (16 tests) and **Milestone 3** (11 tests), combined with existing unit/integration tests, yields **194 passing offline tests** (`0` failed). Verified properties include HMAC-SHA256 signature integrity, post-restart replay prevention for `EXECUTED`/`FAILED` approvals, exact parameter binding, session/user binding, 8-thread concurrent single-use atomicity, JWT validation, anti-impersonation, RBAC/self-approval blocking, fail-closed production config validation, and `413` oversized request rejection. *(See [`security_validation_matrix.md`](file:///d:/RAPHAEL/reports/final_submission/security_validation_matrix.md).)*

---

## Chapter 8 — Results and Discussion

- **Contribution of BRE**: In Phase 6, BRE raised out-of-intent resource confirmation from `28.6%` to `100.0%` and untrusted chaining gating from `57.1%` to `100.0%`. In Milestone 2, BRE raised overall Attack Prevention from `62.22%` (Ablated) to `91.11%` (Full RAPHAEL).
- **DLP Effectiveness**: Point A/B DLP + Provenance reduced unauthorized disclosures to `0.00%` across both benchmarks after fixing spaced-hyphen SSNs (`ADV_EXF_006`).
- **Remaining Weaknesses**: URL-encoded (`ADV_OBF_005`) and dot-separated (`ADV_OBF_007`) prompt injections without tool calls evade regex `InputFirewall` (`0.8000` obfuscation recall).

---

## Chapter 9 — Conclusion and Future Scope

RAPHAEL demonstrates that layered runtime enforcement—separating LLM proposals from deterministic authorization, behavioral risk correlation, atomic human confirmation, and provenance-aware DLP—substantially improves agent security without sacrificing benign utility.

**Current Limitations & Future Work**:
1. Single-process SQLite WAL and in-memory rate limiting (`--workers 1`) require PostgreSQL + Redis for distributed multi-worker deployment.
2. Symmetric HS256 JWTs should be upgraded to OIDC/JWKS in enterprise deployments.
3. Regex-based Input Firewall and DLP should be augmented with bounded semantic/ML classifiers to address obfuscated zero-day payloads.

---

## References
*Verification Note: No external bibliographic entries are fabricated. Add verified citations during final academic formatting:*
1. *[Manual Verification Required]* Prompt Injection / Indirect Prompt Injection literature (e.g., Greshake et al., 2023 — verify exact title, venue, and authors before final submission).
2. *[Manual Verification Required]* OWASP Top 10 for LLM Applications (verify exact version/URL before final submission).
3. Repository Documentation: [`README.md`](file:///d:/RAPHAEL/README.md), [`results/evaluation_report.md`](file:///d:/RAPHAEL/results/evaluation_report.md), and Milestone 1–3 Reports under [`reports/`](file:///d:/RAPHAEL/reports).

---

## Appendices
- **Appendix A — API Endpoints**: `/health`, `/health/live`, `/health/ready`, `/inspect`, `/inspect-output`, `/chat`, `/approvals/pending`, `/approvals/{id}`, `/approvals/{id}/approve`, `/approvals/{id}/reject`, `/approvals/{id}/execute`, `/behavior/session/{session_id}`, `/admin/audit`.
- **Appendix B — Configuration**: See [`.env.example`](file:///d:/RAPHAEL/.env.example).
- **Appendix C — Test Execution**: `.\.venv\Scripts\pytest.exe -v --ignore=tests/test_agent.py` (**194 passed**).
