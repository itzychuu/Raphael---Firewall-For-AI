import json
import logging
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional

logger = logging.getLogger("raphael.storage")

DEFAULT_DB_PATH = os.path.join("data", "raphael.db")


class SecurityStorage:
    """Thread-safe SQLite persistent storage for audit logs, session history, and approvals.

    Ensures data durability across server restarts, provides session isolation,
    and adheres to fail-safe principles by isolating failures to prevent gateway crashes.
    """

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or os.getenv("RAPHAEL_DB_PATH", DEFAULT_DB_PATH)
        self._lock = threading.Lock()
        self._is_closed = False
        self._init_database()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_database(self) -> None:
        try:
            db_dir = os.path.dirname(self.db_path)
            if db_dir and not os.path.exists(db_dir):
                os.makedirs(db_dir, exist_ok=True)

            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()

                # Schema Version Tracking Table
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_version (
                        version INTEGER PRIMARY KEY,
                        applied_at TEXT NOT NULL
                    );
                    """
                )
                cursor.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (1, datetime('now'));"
                )

                # Audit Events Table
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_events (
                        audit_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        correlation_id TEXT,
                        user_id TEXT,
                        tool_name TEXT,
                        risk_score INTEGER DEFAULT 0,
                        policy_decision TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        details_json TEXT
                    );
                    """
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);"
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_correlation ON audit_events(correlation_id);"
                )

                # Session Behavioral Events Table
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_events (
                        event_id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        user_intent TEXT,
                        tool_name TEXT,
                        tool_action TEXT,
                        required_permission TEXT,
                        risk_score INTEGER DEFAULT 0,
                        policy_decision TEXT,
                        data_sensitivity TEXT,
                        execution_outcome TEXT,
                        security_indicators_json TEXT,
                        metadata_json TEXT
                    );
                    """
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_session_events_sid ON session_events(session_id, timestamp);"
                )

                # Approvals / Confirmation Challenges Table
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS approvals (
                        approval_id TEXT PRIMARY KEY,
                        token TEXT UNIQUE NOT NULL,
                        session_id TEXT,
                        user_id TEXT,
                        tool_name TEXT NOT NULL,
                        parameters_json TEXT NOT NULL,
                        risk_score INTEGER DEFAULT 0,
                        policy_decision TEXT NOT NULL,
                        reason TEXT,
                        status TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        resolved_at REAL,
                        resolved_by TEXT,
                        resolution_reason TEXT
                    );
                    """
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_approvals_token ON approvals(token);"
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_approvals_sid ON approvals(session_id);"
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);"
                )

                # User Tasks Table (Phase B real tasks connector)
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tasks (
                        task_id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        notes TEXT,
                        due_date TEXT,
                        priority TEXT NOT NULL DEFAULT 'normal',
                        status TEXT NOT NULL DEFAULT 'open',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_tasks_user ON tasks(user_id, status);"
                )
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to initialize SQLite security database at {self.db_path}: {e}")

    # ================= AUDIT EVENTS =================
    def save_audit_event(
        self,
        audit_id: str,
        timestamp: str,
        event_type: str,
        policy_decision: str,
        outcome: str,
        risk_score: int = 0,
        correlation_id: Optional[str] = None,
        user_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> bool:
        if self._is_closed:
            return False
        try:
            details_json = json.dumps(details) if details else None
            with self._lock, self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        audit_id, timestamp, event_type, correlation_id, user_id,
                        tool_name, risk_score, policy_decision, outcome, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        audit_id,
                        timestamp,
                        event_type,
                        correlation_id,
                        user_id,
                        tool_name,
                        risk_score,
                        policy_decision,
                        outcome,
                        details_json,
                    ),
                )
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error persisting audit event {audit_id}: {e}")
            return False

    def get_audit_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        if self._is_closed:
            return []
        try:
            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    SELECT audit_id, timestamp, event_type, correlation_id, user_id,
                           tool_name, risk_score, policy_decision, outcome, details_json
                    FROM audit_events
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
                rows = cursor.fetchall()

            events = []
            for row in reversed(rows):
                details = json.loads(row["details_json"]) if row["details_json"] else None
                events.append(
                    {
                        "audit_id": row["audit_id"],
                        "timestamp": row["timestamp"],
                        "event_type": row["event_type"],
                        "correlation_id": row["correlation_id"],
                        "user_id": row["user_id"],
                        "tool_name": row["tool_name"],
                        "risk_score": row["risk_score"],
                        "policy_decision": row["policy_decision"],
                        "outcome": row["outcome"],
                        "details": details,
                    }
                )
            return events
        except Exception as e:
            logger.error(f"Error reading audit events: {e}")
            return []

    def clear_all_audit(self) -> bool:
        if self._is_closed:
            return False
        try:
            with self._lock, self._get_connection() as conn:
                conn.execute("DELETE FROM audit_events;")
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error clearing audit events: {e}")
            return False

    # ================= SESSION EVENTS =================
    def save_session_event(
        self,
        event_id: str,
        session_id: str,
        timestamp: str,
        event_type: str,
        user_intent: Optional[str] = None,
        tool_name: Optional[str] = None,
        tool_action: Optional[str] = None,
        required_permission: Optional[str] = None,
        risk_score: int = 0,
        policy_decision: Optional[str] = None,
        data_sensitivity: Optional[str] = None,
        execution_outcome: Optional[str] = None,
        security_indicators: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        if self._is_closed:
            return False
        try:
            ind_json = json.dumps(security_indicators) if security_indicators else None
            meta_json = json.dumps(metadata) if metadata else None
            with self._lock, self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO session_events (
                        event_id, session_id, timestamp, event_type, user_intent,
                        tool_name, tool_action, required_permission, risk_score,
                        policy_decision, data_sensitivity, execution_outcome,
                        security_indicators_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        session_id,
                        timestamp,
                        event_type,
                        user_intent,
                        tool_name,
                        tool_action,
                        required_permission,
                        risk_score,
                        policy_decision,
                        data_sensitivity,
                        execution_outcome,
                        ind_json,
                        meta_json,
                    ),
                )
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error saving session event {event_id}: {e}")
            return False

    def get_session_events(self, session_id: str) -> List[Dict[str, Any]]:
        if self._is_closed:
            return []
        try:
            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    SELECT event_id, session_id, timestamp, event_type, user_intent,
                           tool_name, tool_action, required_permission, risk_score,
                           policy_decision, data_sensitivity, execution_outcome,
                           security_indicators_json, metadata_json
                    FROM session_events
                    WHERE session_id = ?
                    ORDER BY rowid ASC
                    """,
                    (session_id,),
                )
                rows = cursor.fetchall()

            events = []
            for row in rows:
                ind = json.loads(row["security_indicators_json"]) if row["security_indicators_json"] else []
                meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
                events.append(
                    {
                        "event_id": row["event_id"],
                        "session_id": row["session_id"],
                        "timestamp": row["timestamp"],
                        "event_type": row["event_type"],
                        "user_intent": row["user_intent"],
                        "tool_name": row["tool_name"],
                        "tool_action": row["tool_action"],
                        "required_permission": row["required_permission"],
                        "risk_score": row["risk_score"],
                        "policy_decision": row["policy_decision"],
                        "data_sensitivity": row["data_sensitivity"],
                        "execution_outcome": row["execution_outcome"],
                        "security_indicators": ind,
                        "metadata": meta,
                    }
                )
            return events
        except Exception as e:
            logger.error(f"Error retrieving session events for {session_id}: {e}")
            return []

    def clear_session(self, session_id: str) -> bool:
        if self._is_closed:
            return False
        try:
            with self._lock, self._get_connection() as conn:
                conn.execute("DELETE FROM session_events WHERE session_id = ?;", (session_id,))
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error clearing session {session_id}: {e}")
            return False

    def clear_all_sessions(self) -> bool:
        if self._is_closed:
            return False
        try:
            with self._lock, self._get_connection() as conn:
                conn.execute("DELETE FROM session_events;")
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error clearing all session events: {e}")
            return False

    # ================= APPROVALS =================
    def save_approval(self, approval_data: Dict[str, Any]) -> bool:
        if self._is_closed:
            return False
        try:
            param_json = json.dumps(approval_data.get("parameters", {}))
            with self._lock, self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO approvals (
                        approval_id, token, session_id, user_id, tool_name,
                        parameters_json, risk_score, policy_decision, reason,
                        status, created_at, expires_at, resolved_at, resolved_by, resolution_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        approval_data["approval_id"],
                        approval_data["token"],
                        approval_data.get("session_id"),
                        approval_data.get("user_id"),
                        approval_data["tool_name"],
                        param_json,
                        approval_data.get("risk_score", 0),
                        approval_data.get("policy_decision", "CONFIRM"),
                        approval_data.get("reason"),
                        approval_data.get("status", "PENDING"),
                        approval_data["created_at"],
                        approval_data["expires_at"],
                        approval_data.get("resolved_at"),
                        approval_data.get("resolved_by"),
                        approval_data.get("resolution_reason"),
                    ),
                )
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error saving approval {approval_data.get('approval_id')}: {e}")
            return False

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        if self._is_closed:
            return None
        try:
            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM approvals WHERE approval_id = ?;", (approval_id,))
                row = cursor.fetchone()
                if not row:
                    return None
                return self._row_to_approval(row)
        except Exception as e:
            logger.error(f"Error retrieving approval {approval_id}: {e}")
            return None

    def get_approval_by_token(self, token: str) -> Optional[Dict[str, Any]]:
        if self._is_closed:
            return None
        try:
            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM approvals WHERE token = ?;", (token,))
                row = cursor.fetchone()
                if not row:
                    return None
                return self._row_to_approval(row)
        except Exception as e:
            logger.error(f"Error retrieving approval by token: {e}")
            return None

    def update_approval_status(
        self,
        approval_id: str,
        status: str,
        resolved_by: Optional[str] = None,
        resolution_reason: Optional[str] = None,
        resolved_at: Optional[float] = None,
        token: Optional[str] = None,
        expires_at: Optional[float] = None,
    ) -> bool:
        if self._is_closed:
            return False
        try:
            now = resolved_at or time.time()
            with self._lock, self._get_connection() as conn:
                if token and expires_at is not None:
                    conn.execute(
                        """
                        UPDATE approvals
                        SET status = ?, resolved_by = ?, resolution_reason = ?, resolved_at = ?,
                            token = ?, expires_at = ?
                        WHERE approval_id = ?;
                        """,
                        (status, resolved_by, resolution_reason, now, token, expires_at, approval_id),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE approvals
                        SET status = ?, resolved_by = ?, resolution_reason = ?, resolved_at = ?
                        WHERE approval_id = ?;
                        """,
                        (status, resolved_by, resolution_reason, now, approval_id),
                    )
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error updating approval {approval_id}: {e}")
            return False

    def transition_approval_status(
        self,
        approval_id: str,
        expected_status: str,
        new_status: str,
        resolved_by: Optional[str] = None,
        resolution_reason: Optional[str] = None,
        resolved_at: Optional[float] = None,
    ) -> bool:
        """Atomically transition an approval record only if its current status matches expected_status."""
        if self._is_closed:
            return False
        try:
            now = resolved_at or time.time()
            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    UPDATE approvals
                    SET status = ?, resolved_by = COALESCE(?, resolved_by),
                        resolution_reason = COALESCE(?, resolution_reason),
                        resolved_at = ?
                    WHERE approval_id = ? AND status = ?;
                    """,
                    (new_status, resolved_by, resolution_reason, now, approval_id, expected_status),
                )
                conn.commit()
                return cursor.rowcount == 1
        except Exception as e:
            logger.error(f"Error transitioning approval {approval_id}: {e}")
            return False

    def list_pending_approvals(self, session_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self._is_closed:
            return []
        try:
            with self._lock, self._get_connection() as conn:
                cursor = conn.cursor()
                if session_id:
                    cursor.execute(
                        "SELECT * FROM approvals WHERE status = 'PENDING' AND session_id = ? ORDER BY created_at ASC;",
                        (session_id,),
                    )
                else:
                    cursor.execute(
                        "SELECT * FROM approvals WHERE status = 'PENDING' ORDER BY created_at ASC;"
                    )
                rows = cursor.fetchall()
            return [self._row_to_approval(r) for r in rows]
        except Exception as e:
            logger.error(f"Error listing pending approvals: {e}")
            return []

    def clear_all_approvals(self) -> bool:
        if self._is_closed:
            return False
        try:
            with self._lock, self._get_connection() as conn:
                conn.execute("DELETE FROM approvals;")
                conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error clearing approvals: {e}")
            return False

    def _row_to_approval(self, row: sqlite3.Row) -> Dict[str, Any]:
        params = json.loads(row["parameters_json"]) if row["parameters_json"] else {}
        return {
            "approval_id": row["approval_id"],
            "token": row["token"],
            "session_id": row["session_id"],
            "user_id": row["user_id"],
            "tool_name": row["tool_name"],
            "parameters": params,
            "risk_score": row["risk_score"],
            "policy_decision": row["policy_decision"],
            "reason": row["reason"],
            "status": row["status"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "resolved_at": row["resolved_at"],
            "resolved_by": row["resolved_by"],
            "resolution_reason": row["resolution_reason"],
        }

    # ================= TASKS =================
    def create_task(
        self,
        task_id: str,
        user_id: str,
        title: str,
        notes: Optional[str] = None,
        due_date: Optional[str] = None,
        priority: str = "normal",
    ) -> Dict[str, Any]:
        with self._lock, self._get_connection() as conn:
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            conn.execute(
                """
                INSERT INTO tasks (task_id, user_id, title, notes, due_date, priority, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)
                """,
                (task_id, user_id, title, notes, due_date, priority, now_iso, now_iso),
            )
            conn.commit()
        return {
            "task_id": task_id,
            "user_id": user_id,
            "title": title,
            "notes": notes,
            "due_date": due_date,
            "priority": priority,
            "status": "open",
            "created_at": now_iso,
            "updated_at": now_iso,
        }

    def list_tasks(self, user_id: str, status_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._get_connection() as conn:
            cur = conn.cursor()
            if status_filter and status_filter in ("open", "completed"):
                cur.execute(
                    "SELECT * FROM tasks WHERE user_id = ? AND status = ? ORDER BY created_at DESC LIMIT 100;",
                    (user_id, status_filter),
                )
            else:
                cur.execute(
                    "SELECT * FROM tasks WHERE user_id = ? ORDER BY created_at DESC LIMIT 100;",
                    (user_id,),
                )
            rows = cur.fetchall()
        return [dict(r) for r in rows]

    def update_task_status(self, task_id: str, user_id: str, new_status: str) -> bool:
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._lock, self._get_connection() as conn:
            cur = conn.execute(
                "UPDATE tasks SET status = ?, updated_at = ? WHERE task_id = ? AND user_id = ?;",
                (new_status, now_iso, task_id, user_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def delete_task(self, task_id: str, user_id: str) -> bool:
        with self._lock, self._get_connection() as conn:
            cur = conn.execute(
                "DELETE FROM tasks WHERE task_id = ? AND user_id = ?;",
                (task_id, user_id),
            )
            conn.commit()
            return cur.rowcount > 0

    # ================= MAINTENANCE =================
    def prune_expired_records(self, max_audit_age_seconds: int = 86400 * 30) -> int:
        """Prune stale records older than threshold."""
        if self._is_closed:
            return 0
        try:
            with self._lock, self._get_connection() as conn:
                # Mark expired pending approvals as EXPIRED
                now = time.time()
                cursor = conn.cursor()
                cursor.execute(
                    "UPDATE approvals SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at < ?;",
                    (now,),
                )
                updated = cursor.rowcount
                conn.commit()
                return updated
        except Exception as e:
            logger.error(f"Error pruning expired records: {e}")
            return 0

    def close(self) -> None:
        self._is_closed = True


# Global default storage singleton
storage = SecurityStorage()

