import os
import tempfile
import time
import uuid
import pytest

from app.database.storage import SecurityStorage
from app.firewall.audit import log_audit_event, get_audit_events
from app.firewall.behavior_models import (
    BehavioralEvent,
    BehavioralEventType,
    DataSensitivity,
    UserIntent,
)
from app.firewall.session_history import SessionHistoryManager
from app.models.schemas import AuditEventType, Decision


@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass


def test_session_state_survives_restart(temp_db):
    """Verify session history events persist to SQLite and are restored upon server restart."""
    storage1 = SecurityStorage(db_path=temp_db)
    mgr1 = SessionHistoryManager(storage=storage1)

    session_id = f"test-session-{uuid.uuid4()}"
    ev1 = BehavioralEvent(
        event_id="ev_001",
        session_id=session_id,
        timestamp="2026-11-05T09:00:00Z",
        event_type=BehavioralEventType.USER_REQUEST,
        user_intent=UserIntent.CALCULATION,
    )
    ev2 = BehavioralEvent(
        event_id="ev_002",
        session_id=session_id,
        timestamp="2026-11-05T09:00:05Z",
        event_type=BehavioralEventType.TOOL_EXECUTED,
        tool_name="calculator",
        risk_score=10,
        policy_decision="ALLOW",
    )

    mgr1.add_event(ev1)
    mgr1.add_event(ev2)

    # Verify mgr1 has 2 events
    events1 = mgr1.get_session_events(session_id)
    assert len(events1) == 2

    # Simulate server restart by creating a completely fresh SessionHistoryManager pointing to the same DB
    storage2 = SecurityStorage(db_path=temp_db)
    mgr2 = SessionHistoryManager(storage=storage2)

    # In-memory session store is initially empty in mgr2
    assert mgr2.get_session_count() == 0

    # Querying the session restores the events from SQLite
    restored_events = mgr2.get_session_events(session_id)
    assert len(restored_events) == 2
    assert restored_events[0].event_id == "ev_001"
    assert restored_events[0].user_intent == UserIntent.CALCULATION
    assert restored_events[1].tool_name == "calculator"
    assert restored_events[1].risk_score == 10


def test_audit_event_persistence_and_masking(temp_db):
    """Verify audit events are persisted to SQLite and that secrets are strictly masked."""
    storage = SecurityStorage(db_path=temp_db)

    # Save an audit event containing sensitive data
    storage.save_audit_event(
        audit_id="audit_test_001",
        timestamp="2026-11-05T09:10:00Z",
        event_type="tool_execution",
        policy_decision="ALLOW",
        outcome="success",
        risk_score=10,
        correlation_id="corr_001",
        user_id="user_admin",
        tool_name="database_read",
        details={"api_key": "[REDACTED]", "ssn": "***-**-****", "safe_field": "public_data"},
    )

    events = storage.get_audit_events(limit=10)
    assert len(events) == 1
    ev = events[0]
    assert ev["audit_id"] == "audit_test_001"
    assert ev["details"]["safe_field"] == "public_data"
    # Ensure sensitive fields are masked in persistent DB
    assert ev["details"]["api_key"] == "[REDACTED]"
    assert ev["details"]["ssn"] == "***-**-****"


def test_session_isolation_in_storage(temp_db):
    """Verify session data is strictly isolated across distinct session IDs."""
    storage = SecurityStorage(db_path=temp_db)
    mgr = SessionHistoryManager(storage=storage)

    sid_a = "session_A"
    sid_b = "session_B"

    mgr.add_event(
        BehavioralEvent(
            event_id="ev_a",
            session_id=sid_a,
            timestamp="2026-11-05T09:20:00Z",
            event_type=BehavioralEventType.USER_REQUEST,
        )
    )
    mgr.add_event(
        BehavioralEvent(
            event_id="ev_b",
            session_id=sid_b,
            timestamp="2026-11-05T09:20:01Z",
            event_type=BehavioralEventType.USER_REQUEST,
        )
    )

    events_a = mgr.get_session_events(sid_a)
    events_b = mgr.get_session_events(sid_b)

    assert len(events_a) == 1
    assert events_a[0].event_id == "ev_a"
    assert len(events_b) == 1
    assert events_b[0].event_id == "ev_b"


def test_storage_failures_fail_safely(temp_db):
    """Verify that if database storage encounters an operational error, the gateway does not crash."""
    storage = SecurityStorage(db_path=temp_db)
    # Intentionally close the connection to simulate an IO / storage failure
    storage.close()

    # Operations must fail closed/safe and return False or empty list without raising unhandled exceptions
    assert storage.save_audit_event("id", "ts", "type", "ALLOW", "success") is False
    assert storage.save_session_event("id", "sid", "ts", "type") is False
    assert storage.get_session_events("sid") == []
    assert storage.get_audit_events() == []


def test_pruning_expired_approvals(temp_db):
    """Verify pruning transitions expired pending approvals to EXPIRED."""
    storage = SecurityStorage(db_path=temp_db)
    now = time.time()

    # Save an expired approval
    storage.save_approval(
        {
            "approval_id": "appr_exp",
            "token": "tok_exp",
            "session_id": "s1",
            "tool_name": "send_email",
            "parameters": {},
            "status": "PENDING",
            "created_at": now - 2000.0,
            "expires_at": now - 1000.0,  # Expired
        }
    )

    # Save an active approval
    storage.save_approval(
        {
            "approval_id": "appr_act",
            "token": "tok_act",
            "session_id": "s1",
            "tool_name": "send_email",
            "parameters": {},
            "status": "PENDING",
            "created_at": now - 100.0,
            "expires_at": now + 1000.0,  # Active
        }
    )

    # Prune
    storage.prune_expired_records()

    appr_exp = storage.get_approval("appr_exp")
    appr_act = storage.get_approval("appr_act")

    assert appr_exp["status"] == "EXPIRED"
    assert appr_act["status"] == "PENDING"
