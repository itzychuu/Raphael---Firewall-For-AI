import logging
import threading
from collections import OrderedDict, deque
from typing import Any, Dict, List, Optional
from app.firewall.behavior_models import (
    BehavioralEvent,
    BehavioralEventType,
    BehavioralIndicator,
    DataSensitivity,
    UserIntent,
)

logger = logging.getLogger("raphael.session_history")

MAX_EVENTS_PER_SESSION = 50
MAX_SESSIONS = 500


def _dict_to_event(d: Dict[str, Any]) -> BehavioralEvent:
    ev_type = d.get("event_type")
    if isinstance(ev_type, str) and ev_type in BehavioralEventType._value2member_map_:
        event_type = BehavioralEventType(ev_type)
    else:
        event_type = BehavioralEventType.USER_REQUEST

    u_intent = d.get("user_intent")
    user_intent = None
    if isinstance(u_intent, str) and u_intent in UserIntent._value2member_map_:
        user_intent = UserIntent(u_intent)

    d_sens = d.get("data_sensitivity")
    data_sensitivity = None
    if isinstance(d_sens, str) and d_sens in DataSensitivity._value2member_map_:
        data_sensitivity = DataSensitivity(d_sens)

    metadata = d.get("metadata")
    is_tainted = bool(d.get("tainted")) or bool(isinstance(metadata, dict) and metadata.get("tainted"))
    return BehavioralEvent(
        event_id=str(d.get("event_id", "")),
        session_id=str(d.get("session_id", "")),
        timestamp=str(d.get("timestamp", "")),
        event_type=event_type,
        user_intent=user_intent,
        tool_name=d.get("tool_name"),
        tool_action=d.get("tool_action"),
        risk_score=int(d.get("risk_score", 0)),
        policy_decision=d.get("policy_decision"),
        required_permission=d.get("required_permission"),
        data_sensitivity=data_sensitivity,
        execution_outcome=d.get("execution_outcome"),
        security_indicators=d.get("security_indicators") or [],
        tainted=is_tainted,
        metadata=metadata,
    )


class SessionHistoryManager:
    """Thread-safe, bounded, persistent session history manager.
    Maintains chronological order, enforces strict session isolation, and
    syncs with persistent storage to survive server restarts.
    """

    def __init__(
        self,
        max_events_per_session: int = MAX_EVENTS_PER_SESSION,
        max_sessions: int = MAX_SESSIONS,
        storage: Optional[Any] = None,
    ):
        self._max_events = max_events_per_session
        self._max_sessions = max_sessions
        self._storage = storage
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, deque[BehavioralEvent]] = OrderedDict()

    def _get_storage(self) -> Optional[Any]:
        if self._storage is not None:
            return self._storage
        try:
            from app.database.storage import storage
            return storage
        except Exception:
            return None

    def add_event(self, event: BehavioralEvent) -> None:
        """Append an event to the specified session, evicting oldest events or sessions if bounded limits are exceeded."""
        with self._lock:
            session_id = event.session_id
            if session_id in self._sessions:
                self._sessions.move_to_end(session_id)
            else:
                if len(self._sessions) >= self._max_sessions:
                    self._sessions.popitem(last=False)
                self._sessions[session_id] = deque(maxlen=self._max_events)

            self._sessions[session_id].append(event)

        # Persist event to storage (outside memory lock to minimize latency)
        persisted_metadata = dict(event.metadata) if isinstance(event.metadata, dict) else {}
        if event.tainted:
            persisted_metadata["tainted"] = True
        st = self._get_storage()
        if st:
            try:
                st.save_session_event(
                    event_id=event.event_id,
                    session_id=event.session_id,
                    timestamp=event.timestamp,
                    event_type=event.event_type.value if hasattr(event.event_type, "value") else str(event.event_type),
                    user_intent=event.user_intent.value if event.user_intent and hasattr(event.user_intent, "value") else None,
                    tool_name=event.tool_name,
                    tool_action=event.tool_action,
                    required_permission=event.required_permission,
                    risk_score=event.risk_score,
                    policy_decision=event.policy_decision,
                    data_sensitivity=event.data_sensitivity.value if event.data_sensitivity and hasattr(event.data_sensitivity, "value") else None,
                    execution_outcome=event.execution_outcome,
                    security_indicators=event.security_indicators,
                    metadata=persisted_metadata or None,
                )
            except Exception as e:
                logger.warning(f"Failed to persist session event {event.event_id}: {e}")

    def get_session_events(self, session_id: str) -> List[BehavioralEvent]:
        """Retrieve a copy of events for the specified session in chronological order."""
        with self._lock:
            if session_id in self._sessions:
                self._sessions.move_to_end(session_id)
                return list(self._sessions[session_id])

        # If not found in-memory, restore from persistent storage
        st = self._get_storage()
        if st:
            try:
                raw_events = st.get_session_events(session_id)
                if raw_events:
                    restored = deque([_dict_to_event(r) for r in raw_events], maxlen=self._max_events)
                    with self._lock:
                        if len(self._sessions) >= self._max_sessions:
                            self._sessions.popitem(last=False)
                        self._sessions[session_id] = restored
                        return list(restored)
            except Exception as e:
                logger.warning(f"Failed to restore session events for {session_id} from storage: {e}")

        return []

    def clear_session(self, session_id: str) -> bool:
        """Remove a specific session's history both in-memory and from storage."""
        removed_mem = False
        with self._lock:
            if session_id in self._sessions:
                del self._sessions[session_id]
                removed_mem = True

        st = self._get_storage()
        removed_storage = False
        if st:
            try:
                removed_storage = st.clear_session(session_id)
            except Exception:
                pass

        return removed_mem or removed_storage

    def clear_all(self) -> None:
        """Clear all active session histories (useful for test resets)."""
        with self._lock:
            self._sessions.clear()

        st = self._get_storage()
        if st:
            try:
                st.clear_all_sessions()
            except Exception:
                pass

    def is_session_tainted(self, session_id: str) -> bool:
        """Return True if any untrusted external content has entered this session."""
        return any(
            ev.tainted
            or (isinstance(ev.metadata, dict) and bool(ev.metadata.get("tainted")))
            or BehavioralIndicator.INDIRECT_INJECTION_DETECTED.value in (ev.security_indicators or [])
            for ev in self.get_session_events(session_id)
        )

    def get_session_count(self) -> int:
        """Return the number of active tracked sessions in memory."""
        with self._lock:
            return len(self._sessions)


# Global session history manager instance
session_history = SessionHistoryManager()
