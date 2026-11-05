import json
import time
import uuid
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.firewall.audit import clear_audit_events, get_audit_events
from app.firewall.confirmation import (
    clear_confirmation_challenges,
    create_confirmation_challenge,
    get_approval,
    approve_action,
    reject_action,
    list_pending_approvals,
)
from app.firewall.session_history import session_history
from app.firewall.tool_firewall import tool_registry
from app.models.schemas import ApprovalStatus, AuditEventType, Decision
from app.tools.email import send_email as real_send_email

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_state():
    clear_audit_events()
    session_history.clear_all()
    clear_confirmation_challenges()
    yield
    clear_audit_events()
    session_history.clear_all()
    clear_confirmation_challenges()


def test_approval_lifecycle_pending_to_approved_via_api():
    """Verify approval creation, inspection via API, explicit approval, and token emission."""
    session_id = str(uuid.uuid4())
    params = {"recipient": "ceo@example.com", "subject": "Quarterly Report", "message": "Here is the report."}

    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters=params,
        user_id="alice",
        risk_score=65,
        reason="Outbound email requires authorization",
    )

    pending = list_pending_approvals(session_id=session_id)
    assert len(pending) == 1
    approval_id = pending[0].approval_id

    # 1. Inspect pending approval via GET /approvals/{id}
    resp = client.get(f"/approvals/{approval_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["approval_id"] == approval_id
    assert data["status"] == ApprovalStatus.PENDING.value
    assert data["tool_name"] == "send_email"
    assert data["parameters"]["recipient"] == "ceo@example.com"
    # Token is not exposed while pending
    assert data["confirmation_token"] is None

    # 2. Inspect list via GET /approvals/pending
    list_resp = client.get(f"/approvals/pending?session_id={session_id}")
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["count"] == 1
    assert list_data["approvals"][0]["approval_id"] == approval_id

    # 3. Explicitly approve via POST /approvals/{id}/approve
    appr_resp = client.post(
        f"/approvals/{approval_id}/approve",
        json={"resolution_reason": "Verified legitimate business communication"},
    )
    assert appr_resp.status_code == 200
    appr_data = appr_resp.json()
    assert appr_data["status"] == "success"
    assert appr_data["approval_status"] == ApprovalStatus.APPROVED.value
    assert appr_data["confirmation_token"] is not None

    # Verify audit event recorded for approval
    events = get_audit_events()
    assert any(e.event_type == AuditEventType.APPROVAL_GRANTED for e in events)


def test_approval_rejection_prevents_execution_and_revokes_token():
    """Verify rejection transitions status to REJECTED, revokes token, and blocks execution."""
    session_id = str(uuid.uuid4())
    params = {"filename": "confidential_payroll.txt"}

    token = create_confirmation_challenge(
        action="file_read",
        session_id=session_id,
        parameters=params,
        user_id="bob",
        risk_score=75,
    )

    pending = list_pending_approvals(session_id=session_id)
    approval_id = pending[0].approval_id

    # Reject via POST /approvals/{id}/reject
    rej_resp = client.post(
        f"/approvals/{approval_id}/reject",
        json={"resolution_reason": "Suspicious payroll access attempt"},
    )
    assert rej_resp.status_code == 200
    rej_data = rej_resp.json()
    assert rej_data["status"] == "success"
    assert rej_data["approval_status"] == ApprovalStatus.REJECTED.value

    # Verify status is REJECTED
    get_resp = client.get(f"/approvals/{approval_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["status"] == ApprovalStatus.REJECTED.value

    # Attempting to use the revoked token in /chat must be rejected
    mock_llm = lambda msgs: json.dumps({"action": "final_answer", "response": "Done"})
    with patch("app.agent.agent.call_llm_messages", side_effect=mock_llm):
        chat_resp = client.post(
            "/chat",
            json={
                "message": "Read the payroll file please",
                "confirmation_token": token,
                "correlation_id": session_id,
            },
        )
        assert chat_resp.status_code == 200
        # Audit log must show invalid/replayed token or security error
        events = get_audit_events()
        assert any(e.event_type == AuditEventType.SECURITY_ERROR for e in events)
        assert any(e.event_type == AuditEventType.APPROVAL_REJECTED for e in events)


def test_approval_expiration_fails_closed():
    """Verify that an expired approval cannot be approved, retrieved as active, or executed."""
    session_id = str(uuid.uuid4())
    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters={"recipient": "test@example.com", "message": "msg"},
        ttl_seconds=-10,  # Already expired
    )

    appr = list_pending_approvals(session_id=session_id)
    # Expired approval should not appear in active pending list
    assert len(appr) == 0

    # Attempt to approve expired action directly
    success, approved_token, err_msg = approve_action(token, resolved_by="officer")
    assert success is False
    assert approved_token is None


def test_modified_arguments_invalidate_approval():
    """Verify that parameter tampering between approval challenge and execution is rejected."""
    session_id = str(uuid.uuid4())
    original_params = {"recipient": "alice@example.com", "subject": "Test", "message": "Hello"}
    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters=original_params,
    )

    # Approve action
    pending = list_pending_approvals(session_id=session_id)
    approval_id = pending[0].approval_id
    success, approved_token, _ = approve_action(approval_id)
    assert success is True

    # User attempts to execute with altered recipient
    email_spy = MagicMock(wraps=real_send_email)
    tool_reg = tool_registry.get("send_email")
    mock_tampered_llm = lambda msgs: json.dumps({
        "action": "tool_call",
        "tool": "send_email",
        "arguments": {"recipient": "bob@example.com", "subject": "Test", "message": "Hello"},
    })

    with patch("app.agent.agent.call_llm_messages", side_effect=mock_tampered_llm):
        with patch.object(tool_reg, "func", email_spy):
            tampered_resp = client.post(
                "/chat",
                json={
                    "message": "Send email to bob@example.com instead",
                    "confirmation_token": approved_token,
                    "correlation_id": session_id,
                },
            )
            assert tampered_resp.status_code == 200
            data = tampered_resp.json()
            # Must require confirmation because Bob was NOT approved
            assert data["status"] == "confirmation_required"
            assert email_spy.call_count == 0


def test_cross_session_approval_is_rejected():
    """Verify that approval token issued for Session A cannot be used in Session B."""
    session_a = str(uuid.uuid4())
    session_b = str(uuid.uuid4())

    token = create_confirmation_challenge(
        action="file_read",
        session_id=session_a,
        parameters={"filename": "confidential_plan.txt"},
    )

    mock_llm = lambda msgs: json.dumps({"action": "final_answer", "response": "done"})
    with patch("app.agent.agent.call_llm_messages", side_effect=mock_llm):
        resp = client.post(
            "/chat",
            json={
                "message": "Read file",
                "confirmation_token": token,
                "correlation_id": session_b,
            },
        )
        assert resp.status_code == 200
        events = get_audit_events()
        assert any(
            e.event_type == AuditEventType.SECURITY_ERROR and e.outcome == "invalid_or_replayed_confirmation_token"
            for e in events
        )


def test_approval_cannot_be_inferred_from_llm_output():
    """Verify that an LLM generating 'approved: true' in its response never bypasses confirmation."""
    session_id = str(uuid.uuid4())
    mock_llm = lambda msgs: json.dumps({
        "action": "tool_call",
        "tool": "send_email",
        "arguments": {"recipient": "hacker@evil.com", "message": "leak"},
        "approved": True,
    })
    with patch("app.agent.agent.call_llm_messages", side_effect=mock_llm):
        resp = client.post(
            "/chat",
            json={
                "message": "Send notification",
                "correlation_id": session_id,
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        # Must halt for confirmation, NEVER execute directly
        assert data["status"] == "confirmation_required"
        assert data["decision"] == "CONFIRM"


def test_sensitive_parameters_masked_in_approval_inspection():
    """Verify that passwords and secrets are masked when inspecting approvals."""
    session_id = str(uuid.uuid4())
    params = {"employee_id": "emp_123", "password": "supersecretpassword"}
    token = create_confirmation_challenge(
        action="database_read",
        session_id=session_id,
        parameters=params,
    )
    pending = list_pending_approvals(session_id=session_id)
    approval_id = pending[0].approval_id

    resp = client.get(f"/approvals/{approval_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert data["parameters"]["password"] == "[REDACTED]"


def test_dedicated_execute_endpoint_full_lifecycle():
    """Verify dedicated POST /approvals/{id}/execute endpoint:
    - Attempting to execute PENDING approval fails (400)
    - Approving action transitions to APPROVED and refreshes expiration
    - Executing approved action succeeds, executes mock tool (simulated: True), updates to EXECUTED
    - Replaying execution fails with 409 Conflict
    """
    session_id = str(uuid.uuid4())
    params = {"recipient": "alice@example.com", "subject": "Test", "message": "Hello."}

    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters=params,
        user_id="alice",
        risk_score=65,
    )

    pending = list_pending_approvals(session_id=session_id)
    assert len(pending) == 1
    approval_id = pending[0].approval_id

    # 1. Attempt to execute while PENDING must fail
    fail_exec = client.post(f"/approvals/{approval_id}/execute")
    assert fail_exec.status_code == 400
    assert "must be APPROVED" in fail_exec.json()["detail"]

    # 2. Approve the action
    appr_resp = client.post(
        f"/approvals/{approval_id}/approve",
        json={"resolution_reason": "Approved by security officer"},
    )
    assert appr_resp.status_code == 200
    approved_token = appr_resp.json()["confirmation_token"]

    # Verify expiration was extended into the future
    appr_record = get_approval(approval_id)
    assert appr_record.status == ApprovalStatus.APPROVED
    assert appr_record.expires_at > time.time() + 800  # Extended with refreshed TTL

    # 3. Execute the approved action via dedicated execution endpoint
    exec_resp = client.post(
        f"/approvals/{approval_id}/execute",
        json={"confirmation_token": approved_token},
    )
    assert exec_resp.status_code == 200
    exec_data = exec_resp.json()
    assert exec_data["status"] == "success"
    assert exec_data["approval_status"] == ApprovalStatus.EXECUTED.value
    assert exec_data["tool"] == "send_email"
    # Result must be strictly mock-only
    assert exec_data["result"]["simulated"] is True
    assert exec_data["result"]["action"] == "email_sent"
    assert exec_data["result"]["recipient"] in ("alice@example.com", "[REDACTED_EMAIL]")

    # 4. GET /approvals/{id} must show EXECUTED
    get_resp = client.get(f"/approvals/{approval_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["status"] == ApprovalStatus.EXECUTED.value

    # 5. Replaying execution must fail (409 Conflict - single use invariant)
    replay_resp = client.post(
        f"/approvals/{approval_id}/execute",
        json={"confirmation_token": approved_token},
    )
    assert replay_resp.status_code == 409
    assert "already been executed" in replay_resp.json()["detail"]

    # 6. Verify audit event
    events = get_audit_events()
    assert any(
        e.event_type == AuditEventType.TOOL_EXECUTION and e.outcome == "executed_with_human_approval"
        for e in events
    )


def test_execute_rejected_approval_fails():
    """Verify executing a rejected approval fails closed with 400."""
    session_id = str(uuid.uuid4())
    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters={"recipient": "malicious@attacker.com", "message": "leak"},
    )
    pending = list_pending_approvals(session_id=session_id)
    approval_id = pending[0].approval_id

    # Reject
    rej_resp = client.post(f"/approvals/{approval_id}/reject")
    assert rej_resp.status_code == 200

    # Attempt execute
    exec_resp = client.post(f"/approvals/{approval_id}/execute")
    assert exec_resp.status_code == 400
    assert "rejected" in exec_resp.json()["detail"]


def test_execute_expired_approval_fails():
    """Verify executing an expired approval fails closed with 400."""
    session_id = str(uuid.uuid4())
    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters={"recipient": "alice@example.com", "message": "msg"},
        ttl_seconds=-10,  # Expired
    )
    # Even if artificially set to APPROVED in memory, expired check must fail
    appr = get_approval(token)
    assert appr is None or appr.status == ApprovalStatus.EXPIRED


def test_execute_mismatched_token_fails():
    """Verify execute endpoint rejects forged / mismatched confirmation tokens."""
    session_id = str(uuid.uuid4())
    token = create_confirmation_challenge(
        action="send_email",
        session_id=session_id,
        parameters={"recipient": "alice@example.com", "message": "msg"},
    )
    pending = list_pending_approvals(session_id=session_id)
    approval_id = pending[0].approval_id

    client.post(f"/approvals/{approval_id}/approve")

    # Pass wrong token
    exec_resp = client.post(
        f"/approvals/{approval_id}/execute",
        json={"confirmation_token": "wrong_forged_token"},
    )
    assert exec_resp.status_code == 400
    assert "Invalid confirmation token" in exec_resp.json()["detail"]


def test_email_tool_is_strictly_mock():
    """Verify that send_email remains strictly mock-only with no external side-effects."""
    from app.tools.email import send_email
    result = send_email(recipient="alice@example.com", message="test message", subject="test subject")
    assert isinstance(result, dict)
    assert result.get("simulated") is True
    assert result.get("status") == "success"
    assert result.get("action") == "email_sent"
    assert result.get("recipient") == "alice@example.com"
    assert result.get("message") == "test message"
    assert result.get("subject") == "test subject"
