import datetime
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from app.firewall.audit import log_audit_event
from app.models.schemas import ApprovalStatus, AuditEventType, Decision

logger = logging.getLogger("raphael.confirmation")

DEFAULT_EXPIRY_SECONDS = int(os.getenv("RAPHAEL_APPROVAL_TTL_SECONDS", "900"))  # 15 minutes default


def _load_or_create_dev_secret() -> str:
    """Load or persist a stable dev secret so restarts do not invalidate HMAC signatures."""
    secret_file = os.path.join("data", ".secret_key")
    try:
        if os.path.exists(secret_file):
            with open(secret_file, "r", encoding="utf-8") as f:
                content = f.read().strip()
                if content:
                    return content
        os.makedirs(os.path.dirname(secret_file), exist_ok=True)
        new_secret = secrets.token_hex(32)
        with open(secret_file, "w", encoding="utf-8") as f:
            f.write(new_secret)
        return new_secret
    except Exception:
        return secrets.token_hex(32)


_DEFAULT_DEV_SECRET = _load_or_create_dev_secret()
_CURRENT_KEY_VERSION = "v1"

def _get_signing_key(version: str = _CURRENT_KEY_VERSION) -> str:
    env_secret = os.getenv("RAPHAEL_SECRET_KEY")
    if env_secret and env_secret.strip():
        return env_secret.strip()
    if os.getenv("RAPHAEL_ENV", "development").strip().lower() == "production":
        raise RuntimeError("RAPHAEL_SECRET_KEY must be configured in production.")
    return _DEFAULT_DEV_SECRET


class ConfirmationChallenge(BaseModel):
    token: str
    action: str
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    parameters: Dict[str, Any] = Field(default_factory=dict)
    created_at: float = Field(default_factory=time.time)
    expires_at: float
    used: bool = False
    revoked: bool = False
    approval_id: Optional[str] = None
    key_version: str = "v1"


class ApprovalRecord(BaseModel):
    approval_id: str
    token: str
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    tool_name: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    policy_decision: str = "CONFIRM"
    reason: Optional[str] = None
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: float
    expires_at: float
    resolved_at: Optional[float] = None
    resolved_by: Optional[str] = None
    resolution_reason: Optional[str] = None


# Thread-safe in-memory stores
_CHALLENGE_STORE: Dict[str, ConfirmationChallenge] = {}
_APPROVAL_STORE: Dict[str, ApprovalRecord] = {}
_REVOKED_TOKENS: set[str] = set()
_CHALLENGE_LOCK = threading.Lock()
_time_provider: Callable[[], float] = time.time


def _now() -> float:
    return _time_provider()


def set_time_provider(provider: Optional[Callable[[], float]] = None) -> None:
    """Inject a custom clock provider for deterministic expiration testing."""
    global _time_provider
    with _CHALLENGE_LOCK:
        _time_provider = provider or time.time


def canonical_action_id(action: str, parameters: Optional[Dict[str, Any]] = None) -> str:
    """Generate a deterministic, canonical representation of an action and its exact parameters.

    Binds confirmation authorization to the exact approved action and arguments, preventing
    parameter tampering, generic confirmation bypasses, and cross-action privilege escalation.
    """
    if not parameters:
        return action

    if action == "send_email":
        recipient = str(parameters.get("recipient", "")).strip()
        message = str(parameters.get("message", "")).strip()
        subject = str(parameters.get("subject", "Notification")).strip() if parameters.get("subject") else "Notification"
        norm = {"message": message, "recipient": recipient, "subject": subject}
        serialized = json.dumps(norm, sort_keys=True, separators=(",", ":"))
        param_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]
        return f"send_email:{recipient}:{param_hash}"

    if action == "file_read":
        filename = str(parameters.get("filename", "")).strip()
        norm = {"filename": filename}
        serialized = json.dumps(norm, sort_keys=True, separators=(",", ":"))
        param_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]
        return f"file_read:{filename}:{param_hash}"

    # Generic canonical representation for any other action
    cleaned = {}
    for k, v in sorted(parameters.items()):
        if isinstance(v, str):
            cleaned[k] = v.strip()
        else:
            cleaned[k] = v
    serialized = json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
    param_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]
    return f"{action}:{param_hash}"


def _generate_signed_token(
    action: str,
    session_id: Optional[str],
    user_id: Optional[str],
    expires_at: float,
    version: str = _CURRENT_KEY_VERSION,
) -> str:
    """Generate a cryptographically unguessable token with an HMAC-SHA256 signature."""
    raw_id = secrets.token_urlsafe(32)
    key = _get_signing_key(version).encode("utf-8")
    payload = f"{version}:{raw_id}:{action}:{session_id or ''}:{user_id or ''}:{int(expires_at)}"
    sig = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{version}.{raw_id}.{sig}"


def _verify_token_signature(
    token: str,
    action: str,
    session_id: Optional[str],
    user_id: Optional[str],
    expires_at: float,
) -> bool:
    """Verify HMAC signature in constant time using hmac.compare_digest. Fails closed on malformed tokens."""
    if not token or not isinstance(token, str):
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False

    version, raw_id, provided_sig = parts
    if version != _CURRENT_KEY_VERSION or not raw_id or not provided_sig:
        return False

    key = _get_signing_key(version).encode("utf-8")
    payload = f"{version}:{raw_id}:{action}:{session_id or ''}:{user_id or ''}:{int(expires_at)}"
    expected_sig = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(provided_sig, expected_sig)


def create_confirmation_challenge(
    action: str,
    session_id: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
    ttl_seconds: int = DEFAULT_EXPIRY_SECONDS,
    user_id: Optional[str] = None,
    risk_score: int = 65,
    reason: Optional[str] = None,
) -> str:
    """Generate an unguessable, cryptographically bound confirmation challenge and pending approval."""
    now = _now()
    expires_at = now + ttl_seconds
    token = _generate_signed_token(action, session_id, user_id, expires_at)
    approval_id = str(uuid.uuid4())

    challenge = ConfirmationChallenge(
        token=token,
        action=action,
        session_id=session_id,
        user_id=user_id,
        parameters=parameters or {},
        created_at=now,
        expires_at=expires_at,
        used=False,
        revoked=False,
        approval_id=approval_id,
        key_version=_CURRENT_KEY_VERSION,
    )

    approval = ApprovalRecord(
        approval_id=approval_id,
        token=token,
        session_id=session_id,
        user_id=user_id,
        tool_name=action,
        parameters=parameters or {},
        risk_score=risk_score,
        policy_decision="CONFIRM",
        reason=reason or f"Action '{action}' requires explicit confirmation",
        status=ApprovalStatus.PENDING,
        created_at=now,
        expires_at=expires_at,
    )

    with _CHALLENGE_LOCK:
        _CHALLENGE_STORE[token] = challenge
        _APPROVAL_STORE[approval_id] = approval

    # Persist approval and audit event
    try:
        from app.database.storage import storage
        storage.save_approval(approval.model_dump())
    except Exception as e:
        logger.warning(f"Failed to persist approval {approval_id}: {e}")

    log_audit_event(
        event_type=AuditEventType.APPROVAL_CREATED,
        policy_decision=Decision.CONFIRM,
        outcome="approval_pending",
        risk_score=risk_score,
        correlation_id=session_id,
        user_id=user_id,
        tool_name=action,
        details={
            "approval_id": approval_id,
            "expires_at": expires_at,
            "reason": reason,
        },
    )

    return token


def validate_and_consume_challenge(
    token: str,
    action: str,
    session_id: Optional[str] = None,
    parameters: Optional[Dict[str, Any]] = None,
    user_id: Optional[str] = None,
) -> bool:
    """Validate token validity, signature, expiry, parameter binding, and consume atomically (single-use invariant)."""
    if not token:
        return False

    with _CHALLENGE_LOCK:
        if token in _REVOKED_TOKENS:
            return False

        challenge = _CHALLENGE_STORE.get(token)
        if not challenge:
            # Attempt to restore challenge from storage
            try:
                from app.database.storage import storage
                appr_data = storage.get_approval_by_token(token)
                if appr_data:
                    terminal_statuses = {
                        ApprovalStatus.CONSUMED.value,
                        ApprovalStatus.EXECUTED.value,
                        ApprovalStatus.FAILED.value,
                    }
                    challenge = ConfirmationChallenge(
                        token=token,
                        action=appr_data["tool_name"],
                        session_id=appr_data["session_id"],
                        user_id=appr_data["user_id"],
                        parameters=appr_data["parameters"],
                        created_at=appr_data["created_at"],
                        expires_at=appr_data["expires_at"],
                        used=(appr_data["status"] in terminal_statuses),
                        revoked=(appr_data["status"] in (ApprovalStatus.REJECTED.value, ApprovalStatus.EXPIRED.value)),
                        approval_id=appr_data["approval_id"],
                    )
                    _CHALLENGE_STORE[token] = challenge
            except Exception:
                pass

        if not challenge:
            return False

        # Atomic check if already consumed or revoked
        if challenge.used or challenge.revoked:
            return False

        now = _now()
        # Check expiry
        if now > challenge.expires_at:
            if challenge.approval_id and challenge.approval_id in _APPROVAL_STORE:
                _APPROVAL_STORE[challenge.approval_id].status = ApprovalStatus.EXPIRED
            return False

        # Check action match
        if challenge.action != action:
            return False

        # Enforce strict session binding
        if challenge.session_id:
            if not session_id or not secrets.compare_digest(challenge.session_id, session_id):
                return False

        # Enforce strict user_id binding if bound (cannot be bypassed by omitting user_id)
        if challenge.user_id:
            if not user_id or not secrets.compare_digest(challenge.user_id, user_id):
                return False

        # Check cryptographic signature
        if not _verify_token_signature(token, challenge.action, challenge.session_id, challenge.user_id, challenge.expires_at):
            return False

        # Check parameters match exactly if specified in challenge (reject extra/modified keys)
        if challenge.parameters:
            if parameters is None or parameters != challenge.parameters:
                return False

        # If linked to an approval, verify it is not REJECTED, EXPIRED, EXECUTED, CONSUMED, or FAILED
        if challenge.approval_id:
            appr = _APPROVAL_STORE.get(challenge.approval_id)
            if not appr:
                try:
                    from app.database.storage import storage
                    data = storage.get_approval(challenge.approval_id)
                    if data:
                        appr = ApprovalRecord(**data)
                        _APPROVAL_STORE[challenge.approval_id] = appr
                except Exception:
                    pass
            if appr:
                if appr.status in (
                    ApprovalStatus.REJECTED,
                    ApprovalStatus.EXPIRED,
                    ApprovalStatus.CONSUMED,
                    ApprovalStatus.EXECUTED,
                    ApprovalStatus.FAILED,
                ):
                    return False
                appr.status = ApprovalStatus.CONSUMED
                try:
                    from app.database.storage import storage
                    storage.update_approval_status(challenge.approval_id, ApprovalStatus.CONSUMED.value, resolved_at=now)
                except Exception:
                    pass

        # Mark as consumed atomically
        challenge.used = True
        return True


def _set_approval_failed(approval_id: str) -> None:
    """Helper to transition approval record to FAILED on error."""
    with _CHALLENGE_LOCK:
        if approval_id in _APPROVAL_STORE:
            _APPROVAL_STORE[approval_id].status = ApprovalStatus.FAILED
    try:
        from app.database.storage import storage
        storage.update_approval_status(approval_id, ApprovalStatus.FAILED.value)
    except Exception:
        pass


def approve_action(
    approval_id: str,
    resolved_by: str = "security_officer",
    resolution_reason: Optional[str] = None,
    ttl_seconds: Optional[int] = None,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """Explicitly approve a pending confirmation challenge.

    Refreshes the token and expiration duration so that valid human approval
    grants a full active window for execution.

    Returns (success, confirmation_token, error_message).
    """
    now = _now()
    with _CHALLENGE_LOCK:
        appr = _APPROVAL_STORE.get(approval_id)
        if not appr:
            # Check if identifier was passed as a token
            chal = _CHALLENGE_STORE.get(approval_id)
            if chal and chal.approval_id:
                appr = _APPROVAL_STORE.get(chal.approval_id)

        if not appr:
            # Try storage lookup
            try:
                from app.database.storage import storage
                data = storage.get_approval(approval_id)
                if not data:
                    data = storage.get_approval_by_token(approval_id)
                if data:
                    appr = ApprovalRecord(**data)
                    _APPROVAL_STORE[appr.approval_id] = appr
            except Exception:
                pass

        if not appr:
            return False, None, "Approval request not found"

        if appr.status == ApprovalStatus.EXPIRED or now > appr.expires_at:
            appr.status = ApprovalStatus.EXPIRED
            try:
                from app.database.storage import storage
                storage.update_approval_status(appr.approval_id, ApprovalStatus.EXPIRED.value)
            except Exception:
                pass
            return False, None, "Approval request has expired"

        if appr.status == ApprovalStatus.REJECTED:
            return False, None, "Approval request was previously rejected"

        if appr.status in (ApprovalStatus.CONSUMED, ApprovalStatus.EXECUTED):
            return False, None, "Approval request has already been executed"

        # Extend expiration upon human approval
        extension = ttl_seconds if ttl_seconds is not None else DEFAULT_EXPIRY_SECONDS
        new_expires_at = now + extension
        old_token = appr.token
        new_token = _generate_signed_token(
            action=appr.tool_name,
            session_id=appr.session_id,
            user_id=appr.user_id,
            expires_at=new_expires_at,
        )

        old_chal = _CHALLENGE_STORE.pop(old_token, None)
        new_chal = ConfirmationChallenge(
            token=new_token,
            action=appr.tool_name,
            session_id=appr.session_id,
            user_id=appr.user_id,
            parameters=appr.parameters,
            created_at=old_chal.created_at if old_chal else appr.created_at,
            expires_at=new_expires_at,
            used=False,
            revoked=False,
            approval_id=appr.approval_id,
            key_version=_CURRENT_KEY_VERSION,
        )
        _CHALLENGE_STORE[new_token] = new_chal

        # Update status to APPROVED
        appr.status = ApprovalStatus.APPROVED
        appr.token = new_token
        appr.expires_at = new_expires_at
        appr.resolved_at = now
        appr.resolved_by = resolved_by
        appr.resolution_reason = resolution_reason

        target_approval_id = appr.approval_id

    # Persist and log
    try:
        from app.database.storage import storage
        storage.update_approval_status(
            approval_id=target_approval_id,
            status=ApprovalStatus.APPROVED.value,
            resolved_by=resolved_by,
            resolution_reason=resolution_reason,
            resolved_at=now,
            token=new_token,
            expires_at=new_expires_at,
        )
    except Exception as e:
        logger.warning(f"Failed to update approval in storage: {e}")

    log_audit_event(
        event_type=AuditEventType.APPROVAL_GRANTED,
        policy_decision=Decision.ALLOW,
        outcome="approved_by_human",
        risk_score=appr.risk_score,
        correlation_id=appr.session_id,
        user_id=resolved_by,
        tool_name=appr.tool_name,
        details={
            "approval_id": target_approval_id,
            "resolved_by": resolved_by,
            "resolution_reason": resolution_reason,
            "expires_at": new_expires_at,
        },
    )

    return True, new_token, None


def reject_action(
    approval_id: str,
    resolved_by: str = "security_officer",
    resolution_reason: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """Explicitly reject a pending confirmation challenge, revoking the associated token immediately."""
    now = _now()
    with _CHALLENGE_LOCK:
        appr = _APPROVAL_STORE.get(approval_id)
        if not appr:
            # Check if identifier was passed as a token
            chal = _CHALLENGE_STORE.get(approval_id)
            if chal and chal.approval_id:
                appr = _APPROVAL_STORE.get(chal.approval_id)

        if not appr:
            try:
                from app.database.storage import storage
                data = storage.get_approval(approval_id)
                if not data:
                    data = storage.get_approval_by_token(approval_id)
                if data:
                    appr = ApprovalRecord(**data)
                    _APPROVAL_STORE[appr.approval_id] = appr
            except Exception:
                pass

        if not appr:
            return False, "Approval request not found"

        if appr.status in (ApprovalStatus.CONSUMED, ApprovalStatus.EXECUTED):
            return False, "Cannot reject an action that has already been executed"

        appr.status = ApprovalStatus.REJECTED
        appr.resolved_at = now
        appr.resolved_by = resolved_by
        appr.resolution_reason = resolution_reason

        # Immediately revoke the token
        if appr.token in _CHALLENGE_STORE:
            _CHALLENGE_STORE[appr.token].revoked = True
        _REVOKED_TOKENS.add(appr.token)

        target_approval_id = appr.approval_id

    try:
        from app.database.storage import storage
        storage.update_approval_status(
            approval_id=target_approval_id,
            status=ApprovalStatus.REJECTED.value,
            resolved_by=resolved_by,
            resolution_reason=resolution_reason,
            resolved_at=now,
        )
    except Exception as e:
        logger.warning(f"Failed to update rejected approval in storage: {e}")

    log_audit_event(
        event_type=AuditEventType.APPROVAL_REJECTED,
        policy_decision=Decision.BLOCK,
        outcome="rejected_by_human",
        risk_score=appr.risk_score,
        correlation_id=appr.session_id,
        user_id=resolved_by,
        tool_name=appr.tool_name,
        details={
            "approval_id": target_approval_id,
            "resolved_by": resolved_by,
            "resolution_reason": resolution_reason,
        },
    )

    return True, None


def execute_approved_action(
    approval_id: str,
    confirmation_token: Optional[str] = None,
    user_id: Optional[str] = None,
    permissions: Optional[List[str]] = None,
) -> Tuple[bool, Dict[str, Any], Optional[str], int]:
    """Execute an approved action directly through the security gateway.

    Enforces:
    1. Atomic single-use execution (prevents concurrent replay and double-execution).
    2. Lifecycle validity check (status must be APPROVED, not expired/rejected/pending/already executed).
    3. Token verification if confirmation_token is supplied.
    4. Pre-execution least privilege and authorization check.
    5. Strict Pydantic argument re-validation.
    6. Policy re-evaluation.
    7. Sandboxed mock execution (e.g. send_email).
    8. Point A Output Firewall DLP inspection.
    9. Status transition to EXECUTED (or FAILED).
    10. Complete structured audit logging and session persistence.

    Returns (success, result_dict, error_message, http_status_code).
    """
    now = _now()
    with _CHALLENGE_LOCK:
        appr = _APPROVAL_STORE.get(approval_id)
        if not appr:
            try:
                from app.database.storage import storage
                data = storage.get_approval(approval_id)
                if data:
                    appr = ApprovalRecord(**data)
                    _APPROVAL_STORE[approval_id] = appr
            except Exception:
                pass

        if not appr:
            return False, {}, f"Approval request '{approval_id}' was not found", 404

        # Check expiration
        if appr.status == ApprovalStatus.EXPIRED or (appr.status == ApprovalStatus.PENDING and now > appr.expires_at):
            appr.status = ApprovalStatus.EXPIRED
            try:
                from app.database.storage import storage
                storage.update_approval_status(approval_id, ApprovalStatus.EXPIRED.value)
            except Exception:
                pass
            return False, {}, "Approval request has expired", 400

        if appr.status == ApprovalStatus.REJECTED:
            return False, {}, "Approval request was rejected", 400

        if appr.status in (ApprovalStatus.CONSUMED, ApprovalStatus.EXECUTED):
            return False, {}, "Approval request has already been executed", 409

        if appr.status == ApprovalStatus.FAILED:
            return False, {}, "Approval request previously failed execution", 409

        if appr.status != ApprovalStatus.APPROVED:
            return False, {}, f"Approval request has status '{appr.status.value}', must be APPROVED before execution", 400

        if now > appr.expires_at:
            appr.status = ApprovalStatus.EXPIRED
            try:
                from app.database.storage import storage
                storage.update_approval_status(approval_id, ApprovalStatus.EXPIRED.value)
            except Exception:
                pass
            return False, {}, "Approval request has expired", 400

        # Validate confirmation_token is provided, not revoked, matches approval, and has valid signature
        if not confirmation_token or not confirmation_token.strip():
            log_audit_event(
                event_type=AuditEventType.SECURITY_ERROR,
                policy_decision=Decision.BLOCK,
                outcome="missing_confirmation_token_on_execute",
                risk_score=75,
                correlation_id=appr.session_id,
                tool_name=appr.tool_name,
            )
            return False, {}, "Confirmation token is required to execute an approved action", 400

        if confirmation_token.strip() in _REVOKED_TOKENS or appr.token in _REVOKED_TOKENS:
            return False, {}, "Confirmation token has been revoked", 400

        if not secrets.compare_digest(confirmation_token.strip(), appr.token.strip()):
            log_audit_event(
                event_type=AuditEventType.SECURITY_ERROR,
                policy_decision=Decision.BLOCK,
                outcome="invalid_confirmation_token_on_execute",
                risk_score=75,
                correlation_id=appr.session_id,
                tool_name=appr.tool_name,
            )
            return False, {}, "Invalid confirmation token for this approval", 400

        if not _verify_token_signature(appr.token, appr.tool_name, appr.session_id, appr.user_id, appr.expires_at):
            log_audit_event(
                event_type=AuditEventType.SECURITY_ERROR,
                policy_decision=Decision.BLOCK,
                outcome="invalid_token_signature_on_execute",
                risk_score=80,
                correlation_id=appr.session_id,
                tool_name=appr.tool_name,
            )
            return False, {}, "Invalid confirmation token signature", 400

        # Enforce user_id binding if provided or bound
        if appr.user_id and user_id:
            if not secrets.compare_digest(appr.user_id, user_id):
                log_audit_event(
                    event_type=AuditEventType.SECURITY_ERROR,
                    policy_decision=Decision.BLOCK,
                    outcome="user_mismatch_on_execute",
                    risk_score=80,
                    correlation_id=appr.session_id,
                    user_id=user_id,
                    tool_name=appr.tool_name,
                )
                return False, {}, "Approval is bound to a different user identity", 403

        # Atomic single-use transition (in-memory + conditional DB update before execution)
        try:
            from app.database.storage import storage
            if storage.get_approval(approval_id) is not None:
                transitioned = storage.transition_approval_status(
                    approval_id=approval_id,
                    expected_status=ApprovalStatus.APPROVED.value,
                    new_status=ApprovalStatus.CONSUMED.value,
                    resolved_at=now,
                )
                if not transitioned:
                    return False, {}, "Approval request has already been executed or modified", 409
        except Exception as e:
            logger.warning(f"Storage transition check warning for {approval_id}: {e}")

        if appr.token in _CHALLENGE_STORE:
            _CHALLENGE_STORE[appr.token].used = True
        appr.status = ApprovalStatus.EXECUTED

    # Re-evaluate authorization and policy immediately before execution
    from app.firewall.behavior_models import DataSensitivity
    from app.firewall.dlp_detector import scan_data_for_dlp
    from app.firewall.tool_firewall import OUTBOUND_EGRESS_TOOLS, evaluate_tool_policy, tool_registry
    from app.models.schemas import SecurityContext

    reg = tool_registry.get(appr.tool_name)
    if not reg:
        _set_approval_failed(approval_id)
        return False, {}, f"Tool '{appr.tool_name}' is not registered", 400

    # Enforce mode & per-connector toggle at execution time (fail-closed)
    if not tool_registry.is_tool_enabled(reg):
        _set_approval_failed(approval_id)
        return False, {}, f"Tool '{appr.tool_name}' is currently disabled by connector policy", 403

    exec_user_id = user_id or appr.user_id or "default_user"
    action_canonical = canonical_action_id(appr.tool_name, appr.parameters)
    ctx_kwargs: Dict[str, Any] = {
        "user_id": exec_user_id,
        "confirmed_actions": [action_canonical],
    }
    if permissions is not None:
        ctx_kwargs["permissions"] = list(permissions)
    sec_ctx = SecurityContext(**ctx_kwargs)

    if not sec_ctx.has_permission(reg.required_permission):
        _set_approval_failed(approval_id)
        log_audit_event(
            event_type=AuditEventType.TOOL_BLOCKED,
            policy_decision=Decision.BLOCK,
            outcome="permission_denied_on_execute",
            risk_score=80,
            correlation_id=appr.session_id,
            user_id=exec_user_id,
            tool_name=appr.tool_name,
        )
        return False, {}, f"Permission denied: missing '{reg.required_permission}'", 403

    # Re-validate arguments strictly against schema
    try:
        validated_args = reg.schema.model_validate(appr.parameters).model_dump()
    except Exception as val_err:
        _set_approval_failed(approval_id)
        return False, {}, f"Argument validation failed: {val_err}", 422

    # Outbound argument DLP re-check before external dispatch
    if reg.name in OUTBOUND_EGRESS_TOOLS and not sec_ctx.has_permission("disclose:restricted"):
        _, arg_findings = scan_data_for_dlp(validated_args)
        restricted_arg_findings = [f for f in arg_findings if f.sensitivity == DataSensitivity.RESTRICTED.value]
        if restricted_arg_findings:
            _set_approval_failed(approval_id)
            cats = sorted({f.category.value for f in restricted_arg_findings})
            return False, {}, f"Outbound action blocked: restricted sensitive data detected ({', '.join(cats)})", 403

    # Pre-execution policy re-check
    p3_dec, p3_risk, p3_reason = evaluate_tool_policy(reg, validated_args, sec_ctx)
    if p3_dec == Decision.BLOCK:
        _set_approval_failed(approval_id)
        return False, {}, f"Action blocked by policy: {p3_reason}", 403

    # Controlled execution of mock or enabled real tool
    try:
        call_args = dict(validated_args)
        if getattr(reg, "inject_user_id", False):
            call_args["user_id"] = exec_user_id
        raw_result = reg.func(**call_args)
    except Exception as exc:
        _set_approval_failed(approval_id)
        log_audit_event(
            event_type=AuditEventType.SECURITY_ERROR,
            policy_decision=Decision.BLOCK,
            outcome="execution_exception",
            risk_score=70,
            correlation_id=appr.session_id,
            user_id=exec_user_id,
            tool_name=appr.tool_name,
            details={"error": str(exc)},
        )
        return False, {}, f"Tool execution failed: {exc}", 500

    # Point A Output Inspection / DLP
    from app.firewall.output_firewall import scan_data_for_dlp, redact_structured_data, inspect_output
    safe_result = raw_result
    findings_dict = None
    if isinstance(raw_result, dict):
        is_sens, findings = scan_data_for_dlp(raw_result)
        if findings:
            safe_result = redact_structured_data(raw_result, findings)
            findings_dict = {"findings_count": len(findings)}
    elif isinstance(raw_result, str):
        insp = inspect_output(
            content=raw_result,
            security_context=sec_ctx,
            destination="api_client",
            session_id=appr.session_id,
        )
        safe_result = insp.redacted_content or raw_result
        findings_dict = insp.model_dump()

    # Persist EXECUTED status
    try:
        from app.database.storage import storage
        storage.update_approval_status(
            approval_id=approval_id,
            status=ApprovalStatus.EXECUTED.value,
            resolved_by=appr.resolved_by or "security_officer",
            resolution_reason=appr.resolution_reason or "Executed via approval API",
            resolved_at=time.time(),
        )
    except Exception as e:
        logger.warning(f"Failed to update executed approval in storage: {e}")

    log_audit_event(
        event_type=AuditEventType.TOOL_EXECUTION,
        policy_decision=Decision.ALLOW,
        outcome="executed_with_human_approval",
        risk_score=p3_risk,
        correlation_id=appr.session_id,
        user_id=exec_user_id,
        tool_name=appr.tool_name,
        details={
            "approval_id": approval_id,
            "simulated": raw_result.get("simulated", False) if isinstance(raw_result, dict) else False,
        },
    )

    try:
        from app.firewall.behavior_models import BehavioralEvent, BehavioralEventType
        from app.firewall.session_history import session_history
        session_history.add_event(
            BehavioralEvent(
                event_id=str(uuid.uuid4()),
                session_id=appr.session_id or "default",
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                event_type=BehavioralEventType.TOOL_EXECUTED,
                tool_name=appr.tool_name,
                tool_action=appr.tool_name,
                risk_score=p3_risk,
                policy_decision=Decision.ALLOW.value,
                execution_outcome="success",
            )
        )
    except Exception:
        pass

    result_data = {
        "status": "success",
        "approval_id": approval_id,
        "approval_status": ApprovalStatus.EXECUTED,
        "tool": appr.tool_name,
        "result": safe_result,
        "decision": Decision.ALLOW,
        "risk": p3_risk,
        "output_inspection": findings_dict,
    }
    return True, result_data, None, 200


def get_approval(approval_id: str) -> Optional[ApprovalRecord]:
    """Retrieve an approval record by ID, automatically evaluating expiration."""
    now = _now()
    with _CHALLENGE_LOCK:
        appr = _APPROVAL_STORE.get(approval_id)
        if not appr:
            try:
                from app.database.storage import storage
                data = storage.get_approval(approval_id)
                if data:
                    appr = ApprovalRecord(**data)
                    _APPROVAL_STORE[approval_id] = appr
            except Exception:
                pass

        if not appr:
            return None

        # Check expiration
        if appr.status == ApprovalStatus.PENDING and now > appr.expires_at:
            appr.status = ApprovalStatus.EXPIRED
            try:
                from app.database.storage import storage
                storage.update_approval_status(approval_id, ApprovalStatus.EXPIRED.value)
            except Exception:
                pass
            log_audit_event(
                event_type=AuditEventType.APPROVAL_EXPIRED,
                policy_decision=Decision.BLOCK,
                outcome="approval_expired",
                risk_score=appr.risk_score,
                correlation_id=appr.session_id,
                tool_name=appr.tool_name,
                details={"approval_id": approval_id},
            )

        return appr.model_copy()


def list_pending_approvals(session_id: Optional[str] = None) -> List[ApprovalRecord]:
    """List all active pending approvals (filtering out expired ones)."""
    now = _now()
    results = []
    with _CHALLENGE_LOCK:
        for appr in _APPROVAL_STORE.values():
            if session_id and appr.session_id != session_id:
                continue
            if appr.status == ApprovalStatus.PENDING:
                if now > appr.expires_at:
                    appr.status = ApprovalStatus.EXPIRED
                else:
                    results.append(appr.model_copy())

    # Fallback to storage if in-memory is empty
    if not results:
        try:
            from app.database.storage import storage
            persisted = storage.list_pending_approvals(session_id)
            for p in persisted:
                if p["expires_at"] > now:
                    results.append(ApprovalRecord(**p))
        except Exception:
            pass

    return results


def revoke_token(token: str) -> bool:
    """Revoke a token explicitly, preventing future redemption."""
    with _CHALLENGE_LOCK:
        _REVOKED_TOKENS.add(token)
        if token in _CHALLENGE_STORE:
            _CHALLENGE_STORE[token].revoked = True
            return True
    return False


def revoke_all_pending(session_id: str, reason: str = "Revoked by emergency kill switch") -> int:
    """Atomically revoke all pending approvals for a session."""
    revoked_count = 0
    now = _now()
    to_persist: List[str] = []
    with _CHALLENGE_LOCK:
        for appr in _APPROVAL_STORE.values():
            if appr.session_id == session_id and appr.status == ApprovalStatus.PENDING:
                appr.status = ApprovalStatus.REJECTED
                appr.resolved_at = now
                appr.resolution_reason = reason
                _REVOKED_TOKENS.add(appr.token)
                if appr.token in _CHALLENGE_STORE:
                    _CHALLENGE_STORE[appr.token].revoked = True
                to_persist.append(appr.approval_id)
                revoked_count += 1
    try:
        from app.database.storage import storage
        for aid in to_persist:
            storage.update_approval_status(aid, ApprovalStatus.REJECTED.value, resolved_by="kill_switch", resolution_reason=reason)
    except Exception:
        pass
    return revoked_count


def get_challenge_info(token: str) -> Optional[ConfirmationChallenge]:
    """Retrieve challenge info for inspection (returns a snapshot copy)."""
    with _CHALLENGE_LOCK:
        challenge = _CHALLENGE_STORE.get(token)
        if not challenge:
            try:
                from app.database.storage import storage
                data = storage.get_approval_by_token(token)
                if data:
                    terminal_statuses = {
                        ApprovalStatus.CONSUMED.value,
                        ApprovalStatus.EXECUTED.value,
                        ApprovalStatus.FAILED.value,
                    }
                    challenge = ConfirmationChallenge(
                        token=token,
                        action=data["tool_name"],
                        session_id=data["session_id"],
                        user_id=data["user_id"],
                        parameters=data["parameters"],
                        created_at=data["created_at"],
                        expires_at=data["expires_at"],
                        used=(data["status"] in terminal_statuses),
                        revoked=(data["status"] in (ApprovalStatus.REJECTED.value, ApprovalStatus.EXPIRED.value)),
                        approval_id=data["approval_id"],
                    )
                    _CHALLENGE_STORE[token] = challenge
            except Exception:
                pass

        if challenge:
            return challenge.model_copy()
        return None


def clear_confirmation_challenges() -> None:
    """Clear all challenges and approvals (used for test isolation)."""
    with _CHALLENGE_LOCK:
        _CHALLENGE_STORE.clear()
        _APPROVAL_STORE.clear()
        _REVOKED_TOKENS.clear()

    try:
        from app.database.storage import storage
        storage.clear_all_approvals()
    except Exception:
        pass
