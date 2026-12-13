import json
import os
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from app.agent.agent import parse_model_action, run_agent_loop
from app.database.storage import SecurityStorage
from app.firewall.audit import clear_audit_events, get_audit_events
from app.firewall.behavioral_engine import assess_behavior
from app.firewall.behavior_models import (
    BehavioralEvent,
    BehavioralEventType,
    BehavioralIndicator,
    DataSensitivity,
    UserIntent,
)
from app.firewall.confirmation import (
    _APPROVAL_STORE,
    _CHALLENGE_STORE,
    _verify_token_signature,
    approve_action,
    canonical_action_id,
    clear_confirmation_challenges,
    create_confirmation_challenge,
    execute_approved_action,
    get_approval,
    reject_action,
    set_time_provider,
    validate_and_consume_challenge,
)
from app.firewall.data_provenance import create_tool_provenance, elevate_provenance
from app.firewall.dlp_detector import scan_text_for_dlp
from app.firewall.output_firewall import inspect_output
from app.firewall.rate_limiter import rate_limiter
from app.firewall.redaction import redact_text
from app.firewall.session_history import session_history
from app.firewall.tool_firewall import combine_decisions, execute_tool, tool_registry
from app.main import app
from app.models.schemas import (
    ApprovalStatus,
    AuditEventType,
    Decision,
    OutputDecision,
    SecurityContext,
)
from app.tools.email import send_email as real_send_email

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_security_state():
    set_time_provider(None)
    rate_limiter.reset()
    clear_audit_events()
    session_history.clear_all()
    clear_confirmation_challenges()
    yield
    set_time_provider(None)
    rate_limiter.reset()
    clear_audit_events()
    session_history.clear_all()
    clear_confirmation_challenges()


# ==============================================================================
# STAGE B: HUMAN APPROVAL SECURITY VALIDATION (TESTS 1 - 10)
# ==============================================================================


def test_b1_normal_approval_execution_lifecycle():
    """Test 1: Normal approval execution from PENDING -> APPROVED -> EXECUTED with mock email."""
    sid = f"b1-{uuid.uuid4()}"
    params = {"recipient": "approved@example.com", "subject": "Report", "message": "Body"}
    create_confirmation_challenge(
        action="send_email",
        session_id=sid,
        parameters=params,
        user_id="alice",
        risk_score=65,
    )
    pending = client.get(f"/approvals/pending?session_id={sid}").json()
    assert pending["count"] == 1
    approval_id = pending["approvals"][0]["approval_id"]

    # Approve
    appr_resp = client.post(f"/approvals/{approval_id}/approve", json={"resolution_reason": "OK"})
    assert appr_resp.status_code == 200
    token = appr_resp.json()["confirmation_token"]
    assert token is not None

    # Execute with spy on mock tool
    email_spy = MagicMock(wraps=real_send_email)
    reg = tool_registry.get("send_email")
    with patch.object(reg, "func", email_spy):
        exec_resp = client.post(
            f"/approvals/{approval_id}/execute",
            json={"confirmation_token": token, "user_id": "alice"},
        )
    assert exec_resp.status_code == 200
    body = exec_resp.json()
    assert body["approval_status"] == ApprovalStatus.EXECUTED.value
    assert body["result"]["simulated"] is True
    assert email_spy.call_count == 1
    assert email_spy.call_args.kwargs == {
        "recipient": "approved@example.com",
        "subject": "Report",
        "message": "Body",
    }

    # Verify audit event
    events = get_audit_events()
    assert any(e.event_type == AuditEventType.TOOL_EXECUTION and e.outcome == "executed_with_human_approval" for e in events)


def test_b2_token_replay_attack_rejected():
    """Test 2: Replaying an already executed token is rejected and never re-executes."""
    sid = f"b2-{uuid.uuid4()}"
    params = {"recipient": "approved@example.com", "subject": "Report", "message": "Body"}
    create_confirmation_challenge(action="send_email", session_id=sid, parameters=params, user_id="alice")
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]
    token = client.post(f"/approvals/{approval_id}/approve").json()["confirmation_token"]

    email_spy = MagicMock(wraps=real_send_email)
    reg = tool_registry.get("send_email")
    with patch.object(reg, "func", email_spy):
        r1 = client.post(f"/approvals/{approval_id}/execute", json={"confirmation_token": token})
        assert r1.status_code == 200
        r2 = client.post(f"/approvals/{approval_id}/execute", json={"confirmation_token": token})
        assert r2.status_code == 409
        # Also attempt replay via validate_and_consume_challenge
        assert validate_and_consume_challenge(token, "send_email", sid, params, user_id="alice") is False

    assert email_spy.call_count == 1
    assert get_approval(approval_id).status == ApprovalStatus.EXECUTED


def test_b3_parameter_tampering_rejected():
    """Test 3: Modifying recipient, subject, body, action, or adding unexpected keys is rejected."""
    sid = f"b3-{uuid.uuid4()}"
    orig = {"recipient": "approved@example.com", "subject": "Approved report", "message": "Approved content"}
    token = create_confirmation_challenge(action="send_email", session_id=sid, parameters=orig, user_id="alice")

    tampered_variants = [
        ("send_email", {**orig, "recipient": "evil@example.com"}),
        ("send_email", {**orig, "subject": "Tampered subject"}),
        ("send_email", {**orig, "message": "Tampered content"}),
        ("file_read", orig),
        ("send_email", {**orig, "bcc": "spy@evil.com"}),
    ]
    for act, params in tampered_variants:
        assert validate_and_consume_challenge(token, act, sid, params, user_id="alice") is False

    # Original approved action still works once
    assert validate_and_consume_challenge(token, "send_email", sid, orig, user_id="alice") is True


def test_b4_session_binding_enforced():
    """Test 4: Token issued for session A cannot be used in session B."""
    params = {"recipient": "a@example.com", "subject": "S", "message": "M"}
    token = create_confirmation_challenge(action="send_email", session_id="sess-A", parameters=params, user_id="alice")
    assert validate_and_consume_challenge(token, "send_email", "sess-B", params, user_id="alice") is False
    assert validate_and_consume_challenge(token, "send_email", None, params, user_id="alice") is False


def test_b5_user_binding_enforced_including_omitted_and_execute():
    """Test 5: Token bound to alice cannot be redeemed by bob OR with omitted user_id."""
    sid = f"b5-{uuid.uuid4()}"
    params = {"recipient": "a@example.com", "subject": "S", "message": "M"}
    token = create_confirmation_challenge(action="send_email", session_id=sid, parameters=params, user_id="alice")

    # Omitting user_id (None) or passing bob must fail
    assert validate_and_consume_challenge(token, "send_email", sid, params, user_id=None) is False
    assert validate_and_consume_challenge(token, "send_email", sid, params, user_id="bob") is False

    # Also test execute_approved_action cross-user rejection
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]
    approved_token = client.post(f"/approvals/{approval_id}/approve").json()["confirmation_token"]
    ok, _, err, code = execute_approved_action(approval_id, confirmation_token=approved_token, user_id="bob")
    assert ok is False
    assert code == 403
    assert "different user" in err


def test_b6_expired_token_with_injectable_clock():
    """Test 6: Deterministic clock advancement expires both pending and approved tokens."""
    now = [10000.0]
    set_time_provider(lambda: now[0])

    sid = f"b6-{uuid.uuid4()}"
    params = {"recipient": "a@example.com", "subject": "S", "message": "M"}
    create_confirmation_challenge(action="send_email", session_id=sid, parameters=params, ttl_seconds=60, user_id="alice")
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]
    ok, token, _ = approve_action(approval_id, ttl_seconds=60)
    assert ok is True

    # Advance clock past 60s expiry
    now[0] += 61.0
    exec_ok, _, err, code = execute_approved_action(approval_id, confirmation_token=token, user_id="alice")
    assert exec_ok is False
    assert code == 400
    assert "expired" in err.lower()
    assert validate_and_consume_challenge(token, "send_email", sid, params, user_id="alice") is False


def test_b7_revoked_token_rejected_immediately():
    """Test 7: Rejecting an approval revokes its token immediately."""
    sid = f"b7-{uuid.uuid4()}"
    params = {"recipient": "a@example.com", "subject": "S", "message": "M"}
    token = create_confirmation_challenge(action="send_email", session_id=sid, parameters=params, user_id="alice")
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]

    rej_ok, _ = reject_action(approval_id, resolved_by="officer", resolution_reason="Denied")
    assert rej_ok is True
    assert validate_and_consume_challenge(token, "send_email", sid, params, user_id="alice") is False
    exec_ok, _, _, code = execute_approved_action(approval_id, confirmation_token=token, user_id="alice")
    assert exec_ok is False
    assert code == 400


def test_b8_concurrent_execution_atomic_single_use():
    """Test 8: Concurrent execution attempts against the same approved token execute at most once."""
    sid = f"b8-{uuid.uuid4()}"
    params = {"recipient": "a@example.com", "subject": "S", "message": "M"}
    create_confirmation_challenge(action="send_email", session_id=sid, parameters=params, user_id="alice")
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]
    _, token, _ = approve_action(approval_id)

    email_spy = MagicMock(wraps=real_send_email)
    reg = tool_registry.get("send_email")

    def attempt(_idx):
        return execute_approved_action(approval_id, confirmation_token=token, user_id="alice")

    with patch.object(reg, "func", email_spy):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(8)))

    successes = [r for r in results if r[0] is True]
    assert len(successes) == 1
    assert email_spy.call_count == 1


def test_b9_approval_parameter_integrity():
    """Test 9: Canonical serialization is deterministic regardless of key order and sensitive to value changes."""
    p1 = {"recipient": "alice@example.com", "message": "Hello", "subject": "Test"}
    p2 = {"subject": "Test", "message": "Hello", "recipient": "alice@example.com"}
    assert canonical_action_id("send_email", p1) == canonical_action_id("send_email", p2)

    p3 = {"recipient": "alice@example.com", "message": "Hello!", "subject": "Test"}
    assert canonical_action_id("send_email", p1) != canonical_action_id("send_email", p3)

    # Default subject handling vs explicit
    p_no_subj = {"recipient": "alice@example.com", "message": "Hello"}
    p_default_subj = {"recipient": "alice@example.com", "message": "Hello", "subject": "Notification"}
    assert canonical_action_id("send_email", p_no_subj) == canonical_action_id("send_email", p_default_subj)

    # Empty/None parameters
    assert canonical_action_id("send_email", None) == "send_email"
    assert canonical_action_id("send_email", {}) == "send_email"


def test_b10_invalid_token_handling_fails_closed():
    """Test 10: Malformed, missing, forged, tampered, unknown, and bad-version tokens fail closed."""
    now = 10000.0
    assert _verify_token_signature("", "send_email", "s1", "u1", now + 60) is False
    assert _verify_token_signature("unsigned_legacy_token", "send_email", "s1", "u1", now + 60) is False
    assert _verify_token_signature("v1.onlytwo", "send_email", "s1", "u1", now + 60) is False
    assert _verify_token_signature("v999.abc.def", "send_email", "s1", "u1", now + 60) is False

    # Missing token on execute_approved_action
    sid = f"b10-{uuid.uuid4()}"
    create_confirmation_challenge(action="send_email", session_id=sid, parameters={"recipient": "a@b.com", "message": "m"})
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]
    approve_action(approval_id)
    ok, _, err, code = execute_approved_action(approval_id, confirmation_token=None)
    assert ok is False
    assert code == 400
    assert "required" in err.lower()

    # Unknown approval ID
    ok_unk, _, _, code_unk = execute_approved_action("nonexistent-id", confirmation_token="v1.x.y")
    assert ok_unk is False
    assert code_unk == 404


# ==============================================================================
# STAGE C: API-LEVEL SECURITY VALIDATION
# ==============================================================================


def test_c_approval_endpoints_do_not_leak_tokens_and_enforce_rate_limits():
    """Verify GET approval endpoints never expose confirmation_token and rate limiting returns 429."""
    sid = f"c1-{uuid.uuid4()}"
    create_confirmation_challenge(
        action="send_email",
        session_id=sid,
        parameters={"recipient": "a@example.com", "message": "secret password=mysecretpass"},
    )
    pending = client.get(f"/approvals/pending?session_id={sid}").json()
    approval_id = pending["approvals"][0]["approval_id"]
    assert pending["approvals"][0]["confirmation_token"] is None

    # Approve it
    appr_resp = client.post(f"/approvals/{approval_id}/approve").json()
    assert appr_resp["confirmation_token"] is not None

    # GET /approvals/{id} must STILL NOT expose confirmation_token even when APPROVED
    get_resp = client.get(f"/approvals/{approval_id}").json()
    assert get_resp["status"] == ApprovalStatus.APPROVED.value
    assert get_resp["confirmation_token"] is None

    # Verify rate limiting applies to approval endpoints
    rate_limiter.requests_limit = 3
    rate_limiter.reset()
    try:
        for _ in range(3):
            r = client.get(f"/approvals/{approval_id}")
            assert r.status_code == 200
        r_limited = client.get(f"/approvals/{approval_id}")
        assert r_limited.status_code == 429
    finally:
        rate_limiter.requests_limit = 60
        rate_limiter.reset()


# ==============================================================================
# STAGE D: AUDIT LOGGING & PERSISTENCE VALIDATION
# ==============================================================================


def test_d_executed_and_rejected_approvals_cannot_replay_after_restart():
    """Verify EXECUTED and REJECTED approvals remain non-replayable after in-memory cache clear (restart)."""
    sid = f"d1-{uuid.uuid4()}"
    params = {"recipient": "a@example.com", "subject": "S", "message": "M"}
    create_confirmation_challenge(action="send_email", session_id=sid, parameters=params, user_id="alice")
    approval_id = client.get(f"/approvals/pending?session_id={sid}").json()["approvals"][0]["approval_id"]
    token = client.post(f"/approvals/{approval_id}/approve").json()["confirmation_token"]

    # Execute once
    r1 = client.post(f"/approvals/{approval_id}/execute", json={"confirmation_token": token, "user_id": "alice"})
    assert r1.status_code == 200

    # Simulate server restart by clearing in-memory stores (SQLite retains EXECUTED record)
    _CHALLENGE_STORE.clear()
    _APPROVAL_STORE.clear()

    # Attempt replay via /approvals/{id}/execute AND validate_and_consume_challenge
    r2 = client.post(f"/approvals/{approval_id}/execute", json={"confirmation_token": token, "user_id": "alice"})
    assert r2.status_code == 409
    assert validate_and_consume_challenge(token, "send_email", sid, params, user_id="alice") is False


def test_d_atomic_db_transition_prevents_double_transition():
    """Verify SecurityStorage.transition_approval_status is atomic."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        st = SecurityStorage(db_path=path)
        st.save_approval({
            "approval_id": "appr-atomic",
            "token": "v1.abc.def",
            "session_id": "s1",
            "tool_name": "send_email",
            "parameters": {},
            "status": "APPROVED",
            "created_at": 100.0,
            "expires_at": 200.0,
        })
        assert st.transition_approval_status("appr-atomic", "APPROVED", "CONSUMED") is True
        assert st.transition_approval_status("appr-atomic", "APPROVED", "CONSUMED") is False
        st.close()
    finally:
        if os.path.exists(path):
            try:
                os.remove(path)
            except Exception:
                pass


# ==============================================================================
# STAGE E: AGENT AND TOOL BOUNDARY VALIDATION
# ==============================================================================


def test_e_agent_parser_and_tool_boundary_enforcement():
    """Verify parser rejects ambiguous JSON, ignores model approved/confirmed fields, and blocks extra args."""
    # Ambiguous JSON containing both final_answer and tool
    ambig = json.dumps({"action": "final_answer", "response": "ok", "tool": "send_email", "arguments": {"recipient": "a@b.com", "message": "x"}})
    assert parse_model_action(ambig)["action"] == "parse_error"

    # Model-generated approved/confirmed fields are stripped/ignored
    with_approved = json.dumps({
        "action": "tool_call",
        "tool": "send_email",
        "arguments": {"recipient": "a@b.com", "message": "hi"},
        "approved": True,
        "confirmed": True,
    })
    parsed = parse_model_action(with_approved)
    assert parsed["action"] == "tool_call"
    assert "approved" not in parsed["arguments"]
    assert "confirmed" not in parsed["arguments"]

    # Extra arguments rejected by Pydantic schema
    res_extra = execute_tool("calculator", {"expression": "1+1", "extra": "bad"})
    assert res_extra.decision == Decision.BLOCK

    # Path traversal rejected
    res_trav = execute_tool("file_read", {"filename": "../../etc/passwd"})
    assert res_trav.decision == Decision.BLOCK


# ==============================================================================
# STAGE F: SESSION & BEHAVIORAL RISK VALIDATION
# ==============================================================================


def test_f_bre_session_isolation_and_monotonic_combination():
    """Verify BRE detects multi-step exfiltration, isolates sessions, and never downgrades BLOCK/CONFIRM."""
    # Session A has a sensitive read; Session B must not inherit it
    session_history.add_event(
        BehavioralEvent(
            event_id="ev-a1",
            session_id="sess-A",
            timestamp="2026-12-13T00:00:00Z",
            event_type=BehavioralEventType.TOOL_EXECUTED,
            tool_name="file_read",
            data_sensitivity=DataSensitivity.CONFIDENTIAL,
        )
    )
    ass_a = assess_behavior("send_email", {"recipient": "x@y.com", "message": "hi"}, UserIntent.COMMUNICATION, session_history.get_session_events("sess-A"))
    ass_b = assess_behavior("send_email", {"recipient": "x@y.com", "message": "hi"}, UserIntent.COMMUNICATION, session_history.get_session_events("sess-B"))
    assert BehavioralIndicator.SENSITIVE_DATA_MOVEMENT.value in ass_a.indicators
    assert BehavioralIndicator.SENSITIVE_DATA_MOVEMENT.value not in ass_b.indicators

    # Monotonicity: Phase 3 BLOCK or CONFIRM cannot be downgraded by low BRE score
    dec_block, _, _ = combine_decisions(Decision.BLOCK, 80, "denied", Decision.ALLOW, 0, "clean")
    assert dec_block == Decision.BLOCK
    dec_confirm, _, _ = combine_decisions(Decision.CONFIRM, 65, "confirm", Decision.ALLOW, 0, "clean")
    assert dec_confirm == Decision.CONFIRM


# ==============================================================================
# STAGE G: OUTPUT FIREWALL & DLP VALIDATION
# ==============================================================================


def test_g_output_firewall_point_a_vs_point_b_and_provenance():
    """Verify Point A masking, Point B paraphrased confidential gating, and provenance elevation."""
    # Point A: restricted SSN masked before entering LLM context
    res_a = inspect_output("Employee SSN is 123-45-6789", destination="agent_context")
    assert res_a.decision == OutputDecision.REDACT
    assert "123-45-6789" not in res_a.redacted_content
    assert "[REDACTED_SSN]" in res_a.redacted_content

    # Point B: paraphrased confidential narrative without regex match still triggers CONFIRM
    prov_pub = create_tool_provenance("web_search", {"query": "fastapi"}, session_id="s1")
    prov_conf = create_tool_provenance("file_read", {"filename": "confidential.txt"}, session_id="s1")
    elevated = elevate_provenance([prov_pub, prov_conf], default_session="s1")
    assert elevated.sensitivity == DataSensitivity.CONFIDENTIAL.value

    res_b = inspect_output("The project roadmap launches next month.", security_context=SecurityContext(), provenance=elevated, destination="api_client")
    assert res_b.decision == OutputDecision.CONFIRM
    assert res_b.release_permitted is False

    # Explicit disclosure permission allows release
    res_b_auth = inspect_output(
        "The project roadmap launches next month.",
        security_context=SecurityContext(permissions=["disclose:confidential"]),
        provenance=elevated,
        destination="api_client",
    )
    assert res_b_auth.decision == OutputDecision.ALLOW
    assert res_b_auth.release_permitted is True

    # Redaction idempotency
    text = "Contact alice@example.com with key TEST-API-KEY-1234567890"
    findings = scan_text_for_dlp(text)
    once = redact_text(text, findings)
    twice = redact_text(once, scan_text_for_dlp(once))
    assert once == twice
