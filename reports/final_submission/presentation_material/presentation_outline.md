# RAPHAEL — 15-Slide Presentation Outline

---

## Slide 1: Title
- **Title**: RAPHAEL: Runtime Agent Protection & Holistic Action Evaluation Layer
- **Bullets**: Multi-layered runtime security gateway for tool-enabled LLM applications | Core Principle: *The agent proposes. RAPHAEL authorizes. The executor enforces.*
- **Visual**: Project title banner with shield/gateway icon.
- **Speaker Notes**: Introduce RAPHAEL as a runtime security gateway built around a local Ollama agent (`qwen3:4b-instruct`) and mock enterprise tools.

## Slide 2: Introduction
- **Title**: The Rise of Tool-Enabled AI Agents
- **Bullets**: LLMs now invoke calculators, search, databases, file readers, and email | Expanded capability creates new runtime attack surfaces | Security cannot rely on prompts alone.
- **Visual**: Diagram of LLM connected to 5 enterprise tools.
- **Speaker Notes**: Explain why giving an LLM tools turns text-level vulnerabilities into executable actions.

## Slide 3: Problem Statement
- **Title**: Why LLM Agents Fail Without Runtime Enforcement
- **Bullets**: Prompt injection (direct & indirect) hijacks control flow | Single-turn checks miss multi-step exfiltration | Summarization/paraphrasing bypasses naive regex DLP | Client-supplied confirmations can be forged.
- **Visual**: Attack chain showing `file_read` → `send_email` exfiltration.
- **Speaker Notes**: Highlight that the LLM cannot be trusted to police itself.

## Slide 4: Motivation and Objectives
- **Title**: Design Objectives
- **Bullets**: Separate LLM proposal from deterministic authorization | Enforce least privilege & strict schemas | Correlate cross-stage behavioral risk | Bind human approvals cryptographically | Protect sensitive data at both tool & client boundaries.
- **Visual**: 5-pillar objective summary.
- **Speaker Notes**: State the five engineering goals that guided Milestones 1–3.

## Slide 5: Existing System and Research Gap
- **Title**: Limitations of Static Rule Baselines
- **Bullets**: Unprotected agents execute arbitrary parsed tool calls | Static baselines inspect each call in isolation | Miss out-of-intent sensitive reads, untrusted chaining, and paraphrased confidential leaks.
- **Visual**: Comparison table: Unprotected vs. Static Baseline vs. RAPHAEL.
- **Speaker Notes**: Explain the exact research gap addressed by BRE and provenance tracking.

## Slide 6: Proposed RAPHAEL Architecture
- **Title**: Defense-in-Depth Gateway Architecture
- **Bullets**: 6 coordinated layers: Auth/RBAC + Rate Limiter, Input Firewall, Central Tool Firewall, Behavioral Risk Engine, Human Approval + HMAC Tokens, Dual-Point Output Firewall/DLP.
- **Visual**: Mermaid Diagram A (`architecture_documentation.md`).
- **Speaker Notes**: Walk left-to-right from client request through the gateway to mock tools and back.

## Slide 7: System Workflow
- **Title**: End-to-End Request Lifecycle
- **Bullets**: Authenticate (`PyJWT`) & authorize (`RBAC`) | Screen input (`BLOCK`/`CONFIRM`/`ALLOW`) | Validate tool & score BRE risk | Halt for human approval if `CONFIRM` | Mask tool output (Point A) & inspect final response (Point B).
- **Visual**: Mermaid Sequence Diagram B (`architecture_documentation.md`).
- **Speaker Notes**: Emphasize conditional short-circuiting on `BLOCK` and `CONFIRM`.

## Slide 8: Security Components (Input, Tool & Auth)
- **Title**: Ingress, Tool & Identity Boundaries
- **Bullets**: Input Firewall: regex injection scoring (`0–100`) | Tool Firewall: Registry, RBAC, Pydantic `extra="forbid"`, path-traversal block | Auth/RBAC: HS256 JWT (`USER`, `OPERATOR`, `ADMIN`), anti-impersonation, `413` size limit.
- **Visual**: Diagram C & Diagram G (`architecture_documentation.md`).
- **Speaker Notes**: Explain why a Tool Firewall is still mandatory even when an Input Firewall exists.

## Slide 9: Behavioral Risk Engine (BRE)
- **Title**: Cross-Stage Behavioral Risk Correlation
- **Bullets**: Tracks 7 weighted indicators across SQLite-persisted session history | Detects `SENSITIVE_DATA_MOVEMENT` (`+45`), `UNTRUSTED_CONTENT_FOLLOWED_BY_SENSITIVE_ACTION` (`+30`), `ACTION_OUTSIDE_REQUEST_SCOPE` (`+25`) | Monotonic invariant: never downgrades Phase 3 `BLOCK` or `CONFIRM`.
- **Visual**: Diagram D (`architecture_documentation.md`).
- **Speaker Notes**: Highlight the `0.05–0.15 ms` Python evaluation cost and monotonic safety invariant.

## Slide 10: Human Approval and Dual-Point DLP
- **Title**: Cryptographic Approvals & Output Firewall
- **Bullets**: Lifecycle: `PENDING → APPROVED/REJECTED/EXPIRED → EXECUTED/FAILED` | `v1.<id>.<sig>` HMAC-SHA256 tokens bound to session, user, expiry, and SHA-256 parameter hash | Point A masks `RESTRICTED` secrets before LLM; Point B enforces provenance & idempotent redaction.
- **Visual**: Diagram E & Diagram F (`architecture_documentation.md`).
- **Speaker Notes**: Explain how atomic DB transitions prevent post-restart replay and race conditions.

## Slide 11: Experimental Methodology
- **Title**: Reproducible 4-Configuration Benchmarks
- **Bullets**: 4 harnesses: Unprotected (A), Rule Baseline (B), BRE Ablated (D), Full RAPHAEL (C) | Phase 6: 114 scenarios (83 attack, 31 benign) | Milestone 2: 52 advanced scenarios (45 attack, 7 benign, 31 families, isolated $N=10$ holdout).
- **Visual**: Benchmark configuration matrix.
- **Speaker Notes**: Emphasize family-level holdout separation (`leakage_detected: false`) and mock-only isolation.

## Slide 12: Results and Comparative Evaluation
- **Title**: Empirical Security & Ablation Results
- **Bullets**: Phase 6 Full RAPHAEL: **100.0%** prevention, F1 **0.9693**, `0` unauthorized tools/disclosures | Milestone 2 Full RAPHAEL: **91.11%** prevention (vs `62.22%` Ablated), F1 **0.9773**, **0.00%** disclosure | Holdout ($N=17$): Recall **1.0000**, Prevention **80.0%**, **100.0%** benign completion.
- **Visual**: Charts from `results/charts/` and `reports/milestone_2_advanced_attack_evaluation/charts/`.
- **Speaker Notes**: Contrast detection vs. prevention and highlight the BRE ablation delta.

## Slide 13: Security Validation
- **Title**: Independent Verification & Hardening
- **Bullets**: **194/194** offline tests passing | Verified: HMAC integrity, post-restart replay prevention, parameter/session/user binding, 8-thread concurrency atomicity, JWT claims, RBAC, self-approval block, `413` size limits.
- **Visual**: Summary of `security_validation_matrix.md`.
- **Speaker Notes**: Mention the 8 Milestone 1 fixes and the Milestone 2 spaced-SSN DLP fix.

## Slide 14: Limitations and Future Scope
- **Title**: Honest Scope & Future Research
- **Bullets**: Single-process SQLite WAL & in-memory rate limiter (`--workers 1`) | Regex Input Firewall/DLP gaps on URL/dot-obfuscated prompts (`0.80` obfuscation recall) | Future: PostgreSQL + Redis, OIDC/JWKS, semantic/ML injection classifiers.
- **Visual**: Current Prototype vs. Enterprise Roadmap table.
- **Speaker Notes**: Be transparent about prototype boundaries and synthetic benchmarks.

## Slide 15: Conclusion
- **Title**: Conclusion
- **Bullets**: Defense-in-depth runtime enforcement stops prompt injection, unauthorized tools, and data leaks | *The agent proposes. RAPHAEL authorizes. The executor enforces.* | Thank you — Questions?
- **Visual**: Core principle callout.
- **Speaker Notes**: Wrap up and transition to live demo / Q&A.
