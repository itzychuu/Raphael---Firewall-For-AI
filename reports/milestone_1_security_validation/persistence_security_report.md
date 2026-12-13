# RAPHAEL — Persistence & Audit Security Report (Stage D)

## Persistence Architecture
RAPHAEL uses SQLite in `WAL` mode (`app/database/storage.py`, `data/raphael.db`) with thread-local locking (`self._lock`) for `audit_events`, `session_events`, and `approvals`.

## Validated Controls

1. **Approval Creation & Status Persistence**: `create_confirmation_challenge`, `approve_action`, `reject_action`, `get_approval`, and `execute_approved_action` persist state transitions to SQLite.
2. **Post-Restart Non-Replayability**: `test_d_executed_and_rejected_approvals_cannot_replay_after_restart` clears `_CHALLENGE_STORE` and `_APPROVAL_STORE` after execution and confirms both `POST /approvals/{id}/execute` (`409`) and `validate_and_consume_challenge` (`False`) reject replay using the persisted `EXECUTED` record.
3. **Atomic Pre-Execution DB Transition**: `SecurityStorage.transition_approval_status(approval_id, "APPROVED", "CONSUMED")` executes a conditional `UPDATE ... WHERE approval_id = ? AND status = ?` before the tool runs, preventing a crash mid-execution from leaving the database record in `APPROVED` state (`test_d_atomic_db_transition_prevents_double_transition`).
4. **Audit Event Masking**: `mask_sensitive_data` in `app/firewall/audit.py` redacts SSNs, API keys, bearer tokens, and secret-named dictionary keys before logging or persisting (`test_audit_event_persistence_and_masking`).
5. **Fail-Safe Storage Errors**: `test_storage_failures_fail_safely` confirms storage exceptions do not crash the gateway or fail open.

## Scope & Limitations
- SQLite WAL persistence is designed for single-process deployments. Multi-worker deployments require a centralized database (e.g., PostgreSQL) and distributed locking.
