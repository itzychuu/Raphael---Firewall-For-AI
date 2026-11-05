# RAPHAEL System Architecture — PPT Presentation Guide

A high-resolution 16:9 widescreen presentation diagram has been generated and saved to:
`d:\RAPHAEL\system_architecture_diagram.jpg`

---

## 1. System Architecture Diagram

```mermaid
flowchart LR
    %% Ingress
    subgraph Ingress ["1. Ingress & API Gateway"]
        Client["Client / API Caller"] --> Gateway["FastAPI REST Gateway<br/><code>/chat</code> | <code>/inspect</code> | <code>/inspect-output</code>"]
    end

    %% Input Firewall
    subgraph Phase2 ["2. Input Firewall (Phase 2)"]
        Gateway --> InpDet["Prompt Injection & Jailbreak Detector"]
        InpDet --> InpPolicy{"Risk Scorer (0-100)<br/>Policy Decision"}
        InpPolicy -- "BLOCK / CONFIRM" --> InpReject["Safe Denial / Token Challenge"]
    end

    %% Agent Loop
    subgraph AgentCore ["3. Controlled LLM Agent Core"]
        InpPolicy -- "ALLOW / MONITOR" --> ReasoningLoop["Controlled Agent Loop<br/>(Ollama / Qwen-3b Reasoning)"]
    end

    %% Security Gateway (Tool Interception)
    subgraph SecGW ["4. Tool Security Gateway (Pre-Execution)"]
        ReasoningLoop -- "Tool Invocation" --> ToolFW["Phase 3: Central Tool Firewall<br/>• Registry Check<br/>• Least-Privilege RBAC<br/>• Pydantic Schema Validation"]
        ToolFW --> BehEngine["Phase 4: Behavioral Risk Engine<br/>• Intent vs Tool Matching (+25)<br/>• Sensitive Resource (+35)<br/>• Chaining Anomaly (+45)<br/>• Invariant Combiner"]
    end

    %% Sandbox
    subgraph Sandbox ["5. Tool Execution Sandbox"]
        BehEngine -- "ALLOW / MONITOR" --> Execution["Sandbox Tool Runner<br/>• Database Query<br/>• File Reader<br/>• Web Search<br/>• Email<br/>• Calculator"]
        BehEngine -- "BLOCK / CONFIRM" --> Halt["Halt Execution / Challenge Token"]
    end

    %% Phase 5 DLP
    subgraph Phase5 ["6. Output Firewall & DLP (Phase 5)"]
        Execution --> PointA["Point A: Pre-LLM Masking<br/>Mask raw credentials before<br/>entering LLM reasoning context"]
        PointA --> ReasoningLoop
        ReasoningLoop -- "Final Agent Response" --> PointB["Point B: Post-LLM Inspection<br/>• Deterministic DLP (SSN, Keys, PII)<br/>• Provenance Sensitivity Elevation<br/>• Recipient Disclosure Policy"]
        PointB --> ClientOut["Release Sanitized Response to Client"]
    end

    %% Observability
    subgraph Telemetry ["Observability & Telemetry"]
        Gateway -.-> Audit["Structured Audit Logging & Invariant Telemetry"]
        InpPolicy -.-> Audit
        ToolFW -.-> Audit
        BehEngine -.-> Audit
        PointA -.-> Audit
        PointB -.-> Audit
    end

    classDef primary fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#f8fafc;
    classDef firewall fill:#0f172a,stroke:#f59e0b,stroke-width:2px,color:#f8fafc;
    classDef danger fill:#450a0a,stroke:#ef4444,stroke-width:2px,color:#f8fafc;
    classDef audit fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#f8fafc;

    class Client,Gateway,ReasoningLoop,Execution,ClientOut primary;
    class InpDet,InpPolicy,ToolFW,BehEngine,PointA,PointB firewall;
    class InpReject,Halt danger;
    class Audit audit;
```

---

## 2. Recommended PPT Slide Structure & Bullet Points

### Slide: RAPHAEL Architecture & Defense-in-Depth Pipeline

- **Widescreen Graphic**: Insert `system_architecture_diagram.jpg` centrally.
- **Core Narrative / 4-Phase Security Perimeter**:
  1. **Phase 2 (Input Firewall)**: Intercepts prompt injections, adversarial overrides, and jailbreak directives at request ingress before token consumption.
  2. **Phase 3 (Tool Firewall)**: Enforces registry verification, least-privilege RBAC, and strict Pydantic argument type-checking to prevent injection and path traversal.
  3. **Phase 4 (Behavioral Risk Engine)**: Evaluates multi-step action sequences, intent-to-tool correlation, and data staging patterns (e.g., reading sensitive files followed by email exfiltration) using monotonic security invariants.
  4. **Phase 5 (Output Firewall & DLP)**: Employs a dual-checkpoint architecture:
     - **Point A (Pre-LLM)**: Masks credentials and raw secrets so the model context never assimilates or hallucinates them.
     - **Point B (Post-LLM)**: Enforces recipient disclosure authorization and right-to-left idempotent redaction (SSN, API keys, passwords, private keys).
  5. **Audit & Non-Repudiation**: Single-use cryptographic tokens prevent replay confirmation attacks; structured JSON audit logs track end-to-end provenance.
