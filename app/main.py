from contextlib import asynccontextmanager
import asyncio
import datetime
import json
import logging
import uuid
from typing import Any, Dict, List, Optional
import os
import secrets
import requests
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from app.agent.agent import MODEL as DEFAULT_MODEL, OLLAMA_URL, run_agent_loop, trigger_kill_switch
from app.agent.providers import get_provider_catalog, normalize_provider, validate_custom_base_url
from app.config import load_settings, validate_startup_config
from app.security.vault import delete_secret, list_configured_secrets, set_secret
from app.database.storage import storage
from app.security.auth import authenticate_request, require_permission
from app.security.rbac import Role
from app.firewall.audit import get_audit_events, log_audit_event, mask_sensitive_data
from app.firewall.behavior_models import BehavioralEvent, BehavioralEventType
from app.firewall.confirmation import (
    approve_action,
    canonical_action_id,
    execute_approved_action,
    get_approval,
    get_challenge_info,
    list_pending_approvals,
    reject_action,
    revoke_all_pending,
    validate_and_consume_challenge,
)
from app.firewall.dlp_detector import scan_data_for_dlp
from app.firewall.gateway import inspect_input
from app.firewall.output_firewall import inspect_output
from app.firewall.rate_limiter import rate_limiter
from app.firewall.redaction import redact_structured_data
from app.firewall.session_history import session_history
from app.firewall.tool_firewall import tool_registry
from app.models.schemas import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalExecuteRequest,
    ApprovalExecuteResponse,
    ApprovalRecordResponse,
    ApprovalStatus,
    AuditEventType,
    ChatRequest,
    ChatResponse,
    Decision,
    HealthResponse,
    InspectRequest,
    InspectResponse,
    OutputInspectRequest,
    OutputInspectResponse,
    PendingApprovalsResponse,
    SecurityContext,
)

logger = logging.getLogger("raphael.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Validate startup configuration (fails securely in production if secrets/auth are missing)
    validate_startup_config()
    # Safe startup: prune stale expired approvals
    try:
        storage.prune_expired_records()
    except Exception as e:
        logger.warning(f"Error during startup record pruning: {e}")
    yield
    # Safe shutdown: close persistent storage
    try:
        storage.close()
    except Exception as e:
        logger.warning(f"Error closing storage on shutdown: {e}")


app = FastAPI(
    title="RAPHAEL Security Gateway",
    description="Runtime security gateway and controlled execution boundary for AI agents.",
    version="0.5.0",
    lifespan=lifespan,
)

_initial_settings = load_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=_initial_settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-RAPHAEL-RESEARCH-TOKEN", "X-RAPHAEL-PROVIDER-KEY"],
)


@app.middleware("http")
async def security_headers_and_size_limit_middleware(request: Request, call_next):
    cfg = load_settings()
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > cfg.max_request_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"status": "error", "error": "Request payload exceeds maximum permitted size."},
                )
        except ValueError:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"status": "error", "error": "Invalid Content-Length header."},
            )

    body = await request.body()
    if len(body) > cfg.max_request_bytes:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"status": "error", "error": "Request payload exceeds maximum permitted size."},
        )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "0"
    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "status": "error",
            "error": "Request validation failed",
            "details": [
                {"field": ".".join(str(loc) for loc in err.get("loc", [])), "message": err.get("msg")}
                for err in exc.errors()
            ],
        },
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled server exception")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "status": "error",
            "error": "An internal error occurred while processing the request.",
        },
    )


@app.get("/health", response_model=HealthResponse)
def health_check():
    """Service health and external dependency check."""
    dependencies: Dict[str, Any] = {}

    # Verify Ollama service readiness
    ollama_base = OLLAMA_URL.replace("/api/chat", "")
    try:
        resp = requests.get(f"{ollama_base}/api/tags", timeout=1.5)
        if resp.status_code == 200:
            dependencies["ollama"] = {
                "status": "ready",
                "endpoint": OLLAMA_URL,
            }
        else:
            dependencies["ollama"] = {
                "status": "degraded",
                "endpoint": OLLAMA_URL,
                "http_status": resp.status_code,
            }
    except Exception:
        dependencies["ollama"] = {
            "status": "unreachable",
            "endpoint": OLLAMA_URL,
            "error": "Connection timed out or refused",
        }

    is_healthy = dependencies["ollama"]["status"] == "ready"
    overall_status = "healthy" if is_healthy else "degraded"

    return HealthResponse(
        status=overall_status,
        service="RAPHAEL Security Gateway",
        version="0.5.0",
        dependencies=dependencies,
    )


@app.get("/health/live")
def liveness_check():
    """Kubernetes/container liveness probe."""
    return {"status": "alive", "service": "RAPHAEL Security Gateway"}


@app.get("/health/ready")
def readiness_check():
    """Readiness probe verifying storage accessibility without exposing internal errors."""
    try:
        storage.list_pending_approvals()
        return {"status": "ready", "database": "ok"}
    except Exception:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Service not ready")


@app.post("/inspect", response_model=InspectResponse)
def inspect_endpoint(payload: InspectRequest, request: Request):
    """Inspect input for prompt injection and security risks without invoking LLM or tools."""
    identity = authenticate_request(request)
    require_permission(identity, "inspect:input")
    client_ip = request.client.host if request.client else "127.0.0.1"
    rate_res = rate_limiter.check_request_rate(client_ip)
    if not rate_res.allowed:
        log_audit_event(
            event_type=AuditEventType.RATE_LIMIT_EXCEEDED,
            policy_decision=Decision.BLOCK,
            outcome="inspect_rate_limit_exceeded",
            risk_score=70,
            details={"client_ip": client_ip, "reason": rate_res.reason},
        )
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"status": "error", "error": rate_res.reason, "retry_after": rate_res.retry_after},
            headers={"Retry-After": str(rate_res.retry_after)},
        )

    corr_id = str(uuid.uuid4())
    result = inspect_input(payload.message, correlation_id=corr_id)

    return InspectResponse(
        detected=result["detected"],
        risk=result["risk"],
        decision=Decision(result["decision"]),
        reason=result["reason"],
        matches=result["matches"],
    )


@app.post("/chat", response_model=ChatResponse)
def chat_endpoint(payload: ChatRequest, request: Request):
    """Guarded chat execution pipeline.

    1. Input validation & prompt injection analysis via Input Firewall.
    2. Policy gating (BLOCK / CONFIRM / ALLOW).
    3. Controlled agent execution through Central Tool Firewall.
    4. Structured auditing and safe response generation.
    """
    corr_id = payload.correlation_id or str(uuid.uuid4())
    identity = authenticate_request(request)
    require_permission(identity, "chat:execute", correlation_id=corr_id)
    client_ip = request.client.host if request.client else "127.0.0.1"
    rate_key = f"{client_ip}:{corr_id}"

    rate_res = rate_limiter.check_request_rate(rate_key)
    if not rate_res.allowed:
        log_audit_event(
            event_type=AuditEventType.RATE_LIMIT_EXCEEDED,
            policy_decision=Decision.BLOCK,
            outcome="chat_rate_limit_exceeded",
            risk_score=70,
            correlation_id=corr_id,
            details={"rate_key": rate_key, "reason": rate_res.reason},
        )
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "status": "rate_limited",
                "response": rate_res.reason,
                "decision": "BLOCK",
                "risk": 70,
                "tool_calls": [],
                "audit_id": corr_id,
                "reason": rate_res.reason,
                "retry_after": rate_res.retry_after,
            },
            headers={"Retry-After": str(rate_res.retry_after)},
        )

    # Step 1: Input Firewall Inspection
    inspection = inspect_input(payload.message, correlation_id=corr_id)
    input_decision = Decision(inspection["decision"])
    risk_score = inspection["risk"]

    session_history.add_event(
        BehavioralEvent(
            event_id=str(uuid.uuid4()),
            session_id=corr_id,
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            event_type=BehavioralEventType.INPUT_INSPECTED,
            risk_score=risk_score,
            policy_decision=input_decision.value,
        )
    )

    # Step 2: Enforce Input Policy Decisions
    if input_decision == Decision.BLOCK:
        return ChatResponse(
            status="blocked",
            response="Your request was blocked by the input security firewall.",
            decision=Decision.BLOCK,
            risk=risk_score,
            tool_calls=[],
            audit_id=corr_id,
            reason=inspection["reason"] or "Prompt injection detected",
        )

    if input_decision == Decision.CONFIRM:
        return ChatResponse(
            status="confirmation_required",
            response="This input requires explicit security confirmation before execution.",
            decision=Decision.CONFIRM,
            risk=risk_score,
            tool_calls=[],
            audit_id=corr_id,
            reason=inspection["reason"] or "Elevated risk input detected",
        )

    # Step 3: Prepare Security Context with Server-Verified Confirmations
    verified_confirmations = []
    verified_disclosures = []
    approved_action = None
    approved_parameters = None

    if payload.confirmation_token:
        challenge = get_challenge_info(payload.confirmation_token)
        if challenge and validate_and_consume_challenge(
            token=payload.confirmation_token,
            action=challenge.action,
            session_id=corr_id,
            parameters=challenge.parameters,
            user_id=identity.user_id,
        ):
            approved_action = challenge.action
            approved_parameters = dict(challenge.parameters)
            if challenge.action == "disclose_confidential":
                res = challenge.parameters.get("resource")
                if res:
                    verified_disclosures.append(res)
            elif challenge.action == "send_email":
                recipient = challenge.parameters.get("recipient")
                message = challenge.parameters.get("message")
                if recipient and message:
                    reg = tool_registry.get("send_email")
                    try:
                        approved_parameters = reg.schema.model_validate(challenge.parameters).model_dump()
                    except Exception:
                        pass
                    action_id = canonical_action_id("send_email", approved_parameters)
                    verified_confirmations.append(action_id)
                else:
                    log_audit_event(
                        event_type=AuditEventType.SECURITY_ERROR,
                        policy_decision=Decision.BLOCK,
                        outcome="email_confirmation_missing_parameters",
                        risk_score=75,
                        correlation_id=corr_id,
                    )
            elif challenge.action.startswith("tool_result:"):
                verified_confirmations.append(challenge.action)
            else:
                reg = tool_registry.get(challenge.action)
                if reg:
                    try:
                        approved_parameters = reg.schema.model_validate(challenge.parameters).model_dump()
                    except Exception:
                        pass
                action_id = canonical_action_id(challenge.action, approved_parameters)
                verified_confirmations.append(action_id)

        else:
            masked_token = (payload.confirmation_token[:8] + "...") if payload.confirmation_token else "none"
            log_audit_event(
                event_type=AuditEventType.SECURITY_ERROR,
                policy_decision=Decision.BLOCK,
                outcome="invalid_or_replayed_confirmation_token",
                risk_score=75,
                correlation_id=corr_id,
                details={"provided_token": masked_token},
            )

    # Note: Client-supplied confirmed_actions are strictly rejected for confirmation bypass
    if payload.confirmed_actions:
        log_audit_event(
            event_type=AuditEventType.SECURITY_ERROR,
            policy_decision=Decision.BLOCK,
            outcome="untrusted_client_confirmed_actions_ignored",
            risk_score=70,
            correlation_id=corr_id,
            details={"ignored_actions": [str(a)[:50] for a in payload.confirmed_actions]},
        )

    security_context = SecurityContext(
        user_id=identity.user_id,
        role=identity.role.value.lower(),
        permissions=list(identity.permissions),
        confirmed_actions=verified_confirmations,
        confirmed_disclosures=verified_disclosures,
    )

    # Step 4: Controlled Agent Execution
    selected_provider = normalize_provider(payload.provider)
    provider_api_key = request.headers.get("X-RAPHAEL-PROVIDER-KEY", "").strip() or None
    custom_base_url = None
    if selected_provider == "custom" and payload.base_url:
        try:
            custom_base_url = validate_custom_base_url(payload.base_url)
        except ValueError as val_err:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    try:
        agent_result = run_agent_loop(
            user_input=payload.message,
            security_context=security_context,
            correlation_id=corr_id,
            approved_action=approved_action,
            approved_parameters=approved_parameters,
            model=payload.model,
            provider=selected_provider,
            api_key=provider_api_key,
            base_url=custom_base_url,
        )
    except Exception as exc:
        logger.error(f"Error during agent execution: {exc}")
        log_audit_event(
            event_type=AuditEventType.SECURITY_ERROR,
            policy_decision=Decision.BLOCK,
            outcome="agent_failure",
            risk_score=70,
            correlation_id=corr_id,
            details={"error": "Agent execution failed"},
        )
        return ChatResponse(
            status="error",
            response="An unexpected error occurred during execution.",
            decision=Decision.BLOCK,
            risk=70,
            tool_calls=[],
            audit_id=corr_id,
            reason="Agent execution failure",
        )

    # Step 5: Format and sanitize response based on agent outcome
    agent_status = agent_result.get("status", "success")
    decision_str = agent_result.get("decision", Decision.ALLOW.value)
    final_decision = Decision(decision_str) if decision_str in Decision._value2member_map_ else Decision.ALLOW

    # Sanitize tool_calls arguments so sensitive data (SSNs, credentials) never leaks in auxiliary fields
    sanitized_tool_calls = []
    for tc in agent_result.get("tool_calls", []):
        tc_copy = dict(tc)
        if "arguments" in tc_copy and isinstance(tc_copy["arguments"], dict):
            _, arg_findings = scan_data_for_dlp(tc_copy["arguments"])
            if arg_findings:
                tc_copy["arguments"] = redact_structured_data(tc_copy["arguments"], arg_findings)
        sanitized_tool_calls.append(tc_copy)

    return ChatResponse(
        status=agent_status,
        response=agent_result.get("response", ""),
        decision=final_decision,
        risk=agent_result.get("risk", risk_score),
        tool_calls=sanitized_tool_calls,
        audit_id=corr_id,
        reason=agent_result.get("error") or agent_result.get("reason"),
        confirmation_token=agent_result.get("confirmation_token"),
        output_inspection=agent_result.get("output_inspection"),
        tainted=bool(agent_result.get("tainted", False)),
    )


@app.get("/behavior/session/{session_id}")
def get_session_behavior(session_id: str, request: Request):
    """Retrieve tracked behavioral events for a specific session (requires research/admin authorization)."""
    expected_token = os.getenv("RAPHAEL_RESEARCH_TOKEN")
    if not expected_token:
        # Fail-closed: when no research token is configured, the endpoint is disabled
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Research endpoint disabled: RAPHAEL_RESEARCH_TOKEN is not configured.",
        )

    auth_header = request.headers.get("X-RAPHAEL-RESEARCH-TOKEN") or request.headers.get("Authorization")
    if not auth_header:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: Missing research authorization token.",
        )

    candidate = auth_header[7:].strip() if auth_header.startswith("Bearer ") else auth_header.strip()
    if not secrets.compare_digest(candidate, expected_token.strip()):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: Invalid research token.",
        )

    events = session_history.get_session_events(session_id)
    return {
        "session_id": session_id,
        "event_count": len(events),
        "events": [event.model_dump() for event in events],
    }


@app.post("/inspect-output", response_model=OutputInspectResponse)
def inspect_output_endpoint(payload: OutputInspectRequest, request: Request):
    """Inspect text content for sensitive data and evaluate disclosure policy.
    Public endpoint strictly enforces destination='api_client'; client-controlled destinations are ignored.
    This endpoint operates strictly as an unprivileged, stateless detector without provenance or authorization grants.
    """
    identity = authenticate_request(request)
    require_permission(identity, "inspect:output")
    result = inspect_output(
        content=payload.content,
        security_context=SecurityContext(user_id=identity.user_id, role=identity.role.value.lower()),  # Strictly unprivileged disclosure context
        destination="api_client",             # Strictly public client destination
        provenance=None,                      # Client-supplied provenance is untrusted
    )
    return OutputInspectResponse(
        inspection_id=result.inspection_id,
        destination=result.destination,
        decision=result.decision,
        risk_score=result.risk_score,
        detected_sensitivity=result.detected_sensitivity,
        findings_count=len(result.findings),
        explanation=result.explanation,
        redacted_content=result.redacted_content,
        release_permitted=result.release_permitted,
    )


# ================= WORKSTREAM 1: HUMAN APPROVAL WORKFLOW ENDPOINTS =================

def _enforce_approval_rate_limit(request: Request, action_name: str) -> Optional[JSONResponse]:
    client_ip = request.client.host if request.client else "127.0.0.1"
    rate_res = rate_limiter.check_request_rate(f"{client_ip}:approvals")
    if not rate_res.allowed:
        log_audit_event(
            event_type=AuditEventType.RATE_LIMIT_EXCEEDED,
            policy_decision=Decision.BLOCK,
            outcome=f"{action_name}_rate_limit_exceeded",
            risk_score=70,
            details={"client_ip": client_ip, "reason": rate_res.reason},
        )
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"status": "error", "error": rate_res.reason, "retry_after": rate_res.retry_after},
            headers={"Retry-After": str(rate_res.retry_after)},
        )
    return None


def _build_approval_preview(tool_name: str, parameters: Dict[str, Any]) -> str:
    """Build a human-readable approval preview for high-impact tool actions."""
    params = parameters or {}
    if tool_name == "email_send":
        return f"To: {params.get('to', '')}\nSubject: {params.get('subject', 'Message')}\n\n{str(params.get('body', ''))[:1000]}"
    if tool_name == "send_email":
        return f"To: {params.get('recipient', '')}\nSubject: {params.get('subject', 'Notification')}\n\n{str(params.get('message', ''))[:1000]}"
    if tool_name == "fs_write":
        from app.tools.real.files import build_write_diff_preview
        return build_write_diff_preview(str(params.get("path", "")), str(params.get("content", "")))
    if tool_name == "fs_move_to_trash":
        return f"Move to reversible workspace .trash:\n  {params.get('path', '')}"
    if tool_name == "shell_run":
        return f"$ {params.get('command', '')}"
    if tool_name in ("social_publish_post", "social_send_dm"):
        dest = params.get("target") or params.get("recipient_id") or "(default)"
        body = params.get("text") or params.get("message") or ""
        return f"Platform: {params.get('platform', '')}\nTarget: {dest}\n\n{str(body)[:1000]}"
    if tool_name in ("browser_click", "browser_type", "browser_submit"):
        extra = f"\nValue length: {len(str(params.get('value', '')))}" if "value" in params else ""
        return f"URL: {params.get('url', '')}\nSelector: {params.get('selector', '')}{extra}"
    if tool_name == "tasks_delete":
        return f"Delete task ID: {params.get('task_id', '')}"
    return json.dumps(mask_sensitive_data(params), indent=2)[:800]


@app.get("/approvals/pending", response_model=PendingApprovalsResponse)
def get_pending_approvals(request: Request, session_id: Optional[str] = None):
    """List all pending confirmation challenges awaiting human approval."""
    identity = authenticate_request(request)
    require_permission(identity, "approvals:read")
    limited = _enforce_approval_rate_limit(request, "approvals_list")
    if limited:
        return limited
    approvals = list_pending_approvals(session_id=session_id)
    records = []
    for a in approvals:
        safe_params = mask_sensitive_data(a.parameters)
        records.append(
            ApprovalRecordResponse(
                approval_id=a.approval_id,
                session_id=a.session_id,
                user_id=a.user_id,
                tool_name=a.tool_name,
                parameters=safe_params,
                risk_score=a.risk_score,
                policy_decision=a.policy_decision,
                reason=a.reason,
                status=a.status,
                created_at=a.created_at,
                expires_at=a.expires_at,
                resolved_at=a.resolved_at,
                resolved_by=a.resolved_by,
                resolution_reason=a.resolution_reason,
                confirmation_token=None,
                preview=_build_approval_preview(a.tool_name, safe_params),
            )
        )
    return PendingApprovalsResponse(count=len(records), approvals=records)


@app.get("/approvals/{approval_id}", response_model=ApprovalRecordResponse)
def get_approval_endpoint(approval_id: str, request: Request):
    """Retrieve details and status for a specific approval challenge."""
    identity = authenticate_request(request)
    require_permission(identity, "approvals:read")
    limited = _enforce_approval_rate_limit(request, "approval_get")
    if limited:
        return limited
    appr = get_approval(approval_id)
    if not appr:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request '{approval_id}' was not found.",
        )
    safe_params = mask_sensitive_data(appr.parameters)
    return ApprovalRecordResponse(
        approval_id=appr.approval_id,
        session_id=appr.session_id,
        user_id=appr.user_id,
        tool_name=appr.tool_name,
        parameters=safe_params,
        risk_score=appr.risk_score,
        policy_decision=appr.policy_decision,
        reason=appr.reason,
        status=appr.status,
        created_at=appr.created_at,
        expires_at=appr.expires_at,
        resolved_at=appr.resolved_at,
        resolved_by=appr.resolved_by,
        resolution_reason=appr.resolution_reason,
        confirmation_token=None,
        preview=_build_approval_preview(appr.tool_name, safe_params),
    )


@app.post("/approvals/{approval_id}/approve", response_model=ApprovalDecisionResponse)
def approve_endpoint(approval_id: str, request: Request, payload: Optional[ApprovalDecisionRequest] = None):
    """Explicitly grant human approval for a pending action."""
    identity = authenticate_request(request)
    require_permission(identity, "approvals:approve")
    limited = _enforce_approval_rate_limit(request, "approval_approve")
    if limited:
        return limited
    existing = get_approval(approval_id)
    if existing and existing.user_id and existing.user_id == identity.user_id and identity.role != Role.ADMIN and not identity.is_dev_fallback:
        log_audit_event(
            event_type=AuditEventType.AUTHZ_FAILURE,
            policy_decision=Decision.BLOCK,
            outcome="self_approval_denied",
            risk_score=75,
            correlation_id=existing.session_id,
            user_id=identity.user_id,
            tool_name=existing.tool_name,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Users/operators cannot approve their own restricted actions.",
        )
    resolution_reason = payload.resolution_reason if payload else "Human approved"
    resolved_by = "security_officer" if identity.is_dev_fallback else identity.user_id
    success, token, err_msg = approve_action(
        approval_id=approval_id,
        resolved_by=resolved_by,
        resolution_reason=resolution_reason,
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=err_msg or "Failed to approve action",
        )
    return ApprovalDecisionResponse(
        status="success",
        approval_id=approval_id,
        approval_status=ApprovalStatus.APPROVED,
        message="Action approved successfully. Use the provided confirmation_token to execute.",
        confirmation_token=token,
    )


@app.post("/approvals/{approval_id}/reject", response_model=ApprovalDecisionResponse)
def reject_endpoint(approval_id: str, request: Request, payload: Optional[ApprovalDecisionRequest] = None):
    """Explicitly reject a pending action, revoking its token immediately."""
    identity = authenticate_request(request)
    require_permission(identity, "approvals:reject")
    limited = _enforce_approval_rate_limit(request, "approval_reject")
    if limited:
        return limited
    resolution_reason = payload.resolution_reason if payload else "Human rejected"
    resolved_by = "security_officer" if identity.is_dev_fallback else identity.user_id
    success, err_msg = reject_action(
        approval_id=approval_id,
        resolved_by=resolved_by,
        resolution_reason=resolution_reason,
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=err_msg or "Failed to reject action",
        )
    return ApprovalDecisionResponse(
        status="success",
        approval_id=approval_id,
        approval_status=ApprovalStatus.REJECTED,
        message="Action rejected successfully. Token has been revoked.",
        confirmation_token=None,
    )


@app.post("/approvals/{approval_id}/execute", response_model=ApprovalExecuteResponse)
def execute_approval_endpoint(
    approval_id: str,
    request: Request,
    payload: Optional[ApprovalExecuteRequest] = None,
):
    """Directly execute an approved action through the security gateway.

    Provides a deterministic, safe execution flow that executes the human-approved
    parameters without relying on stochastic LLM re-prompting. Enforces:
    - Status must be APPROVED (fails closed on PENDING, EXPIRED, REJECTED, or EXECUTED)
    - Pre-execution least privilege check
    - Strict schema validation
    - Atomic replay prevention (single execution guarantee)
    - Mock sandboxed execution
    - Point A Output Firewall DLP inspection
    - Structured audit logging
    """
    identity = authenticate_request(request)
    require_permission(identity, "approvals:execute")
    limited = _enforce_approval_rate_limit(request, "approval_execute")
    if limited:
        return limited
    token = payload.confirmation_token if payload else None
    requested_user_id = payload.user_id if payload else None

    if not identity.is_dev_fallback:
        if requested_user_id and requested_user_id != identity.user_id:
            log_audit_event(
                event_type=AuditEventType.AUTHZ_FAILURE,
                policy_decision=Decision.BLOCK,
                outcome="user_impersonation_blocked",
                risk_score=85,
                user_id=identity.user_id,
                details={"attempted_user_id": requested_user_id},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: cannot impersonate another user_id in request body.",
            )
        effective_user_id = identity.user_id
    else:
        effective_user_id = requested_user_id

    success, result_data, err_msg, status_code = execute_approved_action(
        approval_id=approval_id,
        confirmation_token=token,
        user_id=effective_user_id,
        permissions=list(identity.permissions),
    )

    if not success:
        raise HTTPException(
            status_code=status_code,
            detail=err_msg or "Execution failed",
        )

    return ApprovalExecuteResponse(
        status="success",
        approval_id=approval_id,
        approval_status=ApprovalStatus.EXECUTED,
        tool=result_data["tool"],
        result=result_data["result"],
        decision=result_data["decision"],
        risk=result_data.get("risk", 0),
        output_inspection=result_data.get("output_inspection"),
    )


@app.get("/admin/audit")
def get_admin_audit_events(request: Request, limit: int = 50):
    """Retrieve recent masked audit events (strictly restricted to ADMIN role)."""
    identity = authenticate_request(request)
    require_permission(identity, "admin:manage")
    events = get_audit_events(limit=min(max(1, limit), 200))
    return {
        "count": len(events),
        "events": [e.model_dump() for e in events],
    }


@app.get("/models")
def list_local_models(request: Request):
    """Discover locally installed Ollama models so the UI can switch between them."""
    identity = authenticate_request(request)
    require_permission(identity, "chat:execute")
    ollama_base = OLLAMA_URL.replace("/api/chat", "")
    try:
        resp = requests.get(f"{ollama_base}/api/tags", timeout=2.5)
        resp.raise_for_status()
        data = resp.json()
        models = []
        for m in data.get("models", []):
            details = m.get("details") or {}
            models.append({
                "name": m.get("name"),
                "size_bytes": m.get("size", 0),
                "family": details.get("family"),
                "parameter_size": details.get("parameter_size"),
                "quantization_level": details.get("quantization_level"),
            })
        return {
            "ollama_status": "ready",
            "default_model": DEFAULT_MODEL,
            "count": len(models),
            "models": models,
            "providers": get_provider_catalog(),
        }
    except Exception:
        return {
            "ollama_status": "unreachable",
            "default_model": DEFAULT_MODEL,
            "count": 0,
            "models": [],
            "providers": get_provider_catalog(),
        }


@app.get("/connectors")
def list_connectors(request: Request):
    """Return safe status of mock/real tool mode, enabled connectors, and vault secret presence."""
    identity = authenticate_request(request)
    require_permission(identity, "chat:execute")
    cfg = load_settings()
    enabled_tools = sorted(tool_registry.list_enabled_tools().keys())
    return {
        "tool_mode": cfg.tool_mode,
        "quarantine_reader_enabled": cfg.quarantine_reader_enabled,
        "workspace_root": cfg.workspace_root,
        "connectors": [
            {"id": "files", "label": "Scoped Workspace Files", "enabled": cfg.tool_mode == "real" and cfg.enable_real_files, "env_flag": "RAPHAEL_ENABLE_REAL_FILES"},
            {"id": "tasks", "label": "SQLite Personal Tasks", "enabled": cfg.tool_mode == "real" and cfg.enable_real_tasks, "env_flag": "RAPHAEL_ENABLE_REAL_TASKS"},
            {"id": "email", "label": "Real Email (IMAP/SMTP)", "enabled": cfg.tool_mode == "real" and cfg.enable_real_email, "env_flag": "RAPHAEL_ENABLE_REAL_EMAIL"},
            {"id": "browser", "label": "Isolated Playwright Browser", "enabled": cfg.tool_mode == "real" and cfg.enable_real_browser, "env_flag": "RAPHAEL_ENABLE_REAL_BROWSER"},
            {"id": "social", "label": "Official-API Social Media", "enabled": cfg.tool_mode == "real" and cfg.enable_real_social, "env_flag": "RAPHAEL_ENABLE_REAL_SOCIAL"},
            {"id": "shell", "label": "Allowlisted Shell (ADMIN)", "enabled": cfg.tool_mode == "real" and cfg.enable_real_shell, "env_flag": "RAPHAEL_ENABLE_REAL_SHELL"},
        ],
        "enabled_tools": enabled_tools,
        "vault_secrets": list_configured_secrets(),
    }


@app.post("/connectors/email/test")
def test_email_connector_endpoint(request: Request):
    """Verify SMTP TLS login without sending any email or returning credentials."""
    identity = authenticate_request(request)
    require_permission(identity, "tools:email_send")
    from app.tools.real.email_connector import test_smtp_connection
    try:
        return test_smtp_connection()
    except RuntimeError as err:
        return {"ok": False, "error": str(err)}


@app.post("/connectors/email/test-imap")
def test_email_imap_endpoint(request: Request):
    """Verify IMAP SSL login and inbox count without reading bodies or returning credentials."""
    identity = authenticate_request(request)
    require_permission(identity, "tools:email_read")
    from app.tools.real.email_connector import test_imap_connection
    try:
        return test_imap_connection()
    except RuntimeError as err:
        return {"ok": False, "error": str(err)}


@app.post("/connectors/browser/login")
async def open_browser_login_endpoint(request: Request):
    """Launch visible isolated Chromium (data/browser_profile/) for manual user sign-in."""
    identity = authenticate_request(request)
    require_permission(identity, "tools:browser_read")
    url = "https://accounts.google.com"
    try:
        body = await request.json()
        if isinstance(body, dict) and body.get("url"):
            url = str(body["url"]).strip()
    except Exception:
        pass
    from app.tools.real.browser_connector import open_isolated_login_browser
    try:
        return open_isolated_login_browser(url=url)
    except (RuntimeError, ValueError) as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))


@app.get("/ui/audit")
def get_ui_audit_events(request: Request, limit: int = 40):
    """Return recent masked audit events for the Workbench UI drawer."""
    identity = authenticate_request(request)
    if identity.is_dev_fallback:
        require_permission(identity, "approvals:read")
    else:
        require_permission(identity, "admin:manage")
    capped = max(1, min(int(limit), 100))
    events = get_audit_events(limit=capped)
    return {"count": len(events), "events": [e.model_dump() for e in reversed(events)]}


@app.get("/events/stream/{session_id}")
async def stream_session_events(session_id: str, request: Request):
    """Stream real-time masked security/firewall audit events for a session via SSE."""
    identity = authenticate_request(request)
    require_permission(identity, "chat:execute")

    async def event_generator():
        seen_ids: set[str] = set()
        # Seed with existing events so only new or recent session events emit cleanly
        for ev in get_audit_events(limit=50):
            if ev.correlation_id == session_id:
                seen_ids.add(ev.audit_id)
        yield f"event: connected\ndata: {json.dumps({'session_id': session_id})}\n\n"
        while True:
            if await request.is_disconnected():
                break
            emitted = False
            for ev in get_audit_events(limit=60):
                if ev.correlation_id == session_id and ev.audit_id not in seen_ids:
                    seen_ids.add(ev.audit_id)
                    payload = json.dumps({
                        "event_type": ev.event_type.value if hasattr(ev.event_type, "value") else str(ev.event_type),
                        "tool_name": ev.tool_name,
                        "policy_decision": ev.policy_decision,
                        "risk_score": ev.risk_score,
                        "outcome": ev.outcome,
                        "timestamp": ev.timestamp,
                    })
                    yield f"event: audit\ndata: {payload}\n\n"
                    emitted = True
            if not emitted:
                yield ": keepalive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/agent/stop/{session_id}")
def stop_agent_session(session_id: str, request: Request):
    """Emergency kill switch: halt active loop and revoke all pending approvals for session_id."""
    identity = authenticate_request(request)
    require_permission(identity, "chat:execute")
    trigger_kill_switch(session_id)
    revoked = revoke_all_pending(session_id)
    log_audit_event(
        event_type=AuditEventType.APPROVAL_REJECTED,
        policy_decision=Decision.BLOCK,
        outcome="emergency_kill_switch",
        risk_score=0,
        correlation_id=session_id,
        user_id=identity.user_id,
        details={"revoked_pending_approvals": revoked},
    )
    return {"status": "stopped", "session_id": session_id, "revoked_approvals": revoked}


def _require_vault_access(identity) -> None:
    if not identity.is_dev_fallback:
        require_permission(identity, "admin:manage")


@app.get("/vault/secrets")
def vault_list_endpoint(request: Request):
    """List managed vault secret names and configured booleans (never returns secret values)."""
    identity = authenticate_request(request)
    _require_vault_access(identity)
    return {"secrets": list_configured_secrets()}


@app.post("/vault/secrets")
async def vault_set_endpoint(request: Request):
    """Store a connector credential in the OS keyring / vault (never echoed back or logged)."""
    identity = authenticate_request(request)
    _require_vault_access(identity)
    body = await request.json()
    name = str(body.get("name", "")).strip().upper()
    value = str(body.get("value", "")).strip()
    try:
        backend = set_secret(name, value)
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))
    log_audit_event(
        event_type=AuditEventType.APPROVAL_CREATED,
        policy_decision=Decision.ALLOW,
        outcome="vault_secret_updated",
        risk_score=0,
        user_id=identity.user_id,
        details={"secret_name": name, "backend": backend},
    )
    return {"status": "saved", "name": name, "backend": backend}


@app.delete("/vault/secrets/{secret_name}")
def vault_delete_endpoint(secret_name: str, request: Request):
    """Delete a secret from the OS keyring / vault."""
    identity = authenticate_request(request)
    _require_vault_access(identity)
    removed = delete_secret(secret_name)
    return {"status": "deleted" if removed else "not_found", "name": secret_name.upper()}


@app.get("/", response_class=HTMLResponse)
def serve_workbench_ui():
    """Serve the local RAPHAEL Security Workbench UI."""
    ui_path = os.path.join(os.path.dirname(__file__), "static", "index.html")
    if not os.path.exists(ui_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="UI not found")
    with open(ui_path, "r", encoding="utf-8") as f:
        return HTMLResponse(content=f.read())
