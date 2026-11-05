import logging
import os
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Dict, Optional, Tuple

from app.firewall.audit import log_audit_event
from app.models.schemas import AuditEventType, Decision

logger = logging.getLogger("raphael.rate_limiter")


class RateLimitResult:
    def __init__(
        self,
        allowed: bool,
        retry_after: int = 0,
        limit_type: Optional[str] = None,
        reason: Optional[str] = None,
    ):
        self.allowed = allowed
        self.retry_after = retry_after
        self.limit_type = limit_type
        self.reason = reason

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "retry_after": self.retry_after,
            "limit_type": self.limit_type,
            "reason": self.reason,
        }


class RateLimiter:
    """Thread-safe sliding-window rate limiter for requests, tool calls, sensitive operations, and denied actions.

    Architecture Note:
    This rate limiter operates within a single process. It is thread-safe across concurrent threads
    within the same application worker. In a distributed multi-worker deployment, an external shared
    store (e.g., Redis cluster) would be required to coordinate limits across distinct worker processes.
    """

    def __init__(
        self,
        time_provider: Optional[Callable[[], float]] = None,
        requests_per_minute: Optional[int] = None,
        tool_calls_per_minute: Optional[int] = None,
        sensitive_calls_per_minute: Optional[int] = None,
        denied_actions_max: Optional[int] = None,
        denied_actions_window: Optional[int] = None,
        denied_cooldown: Optional[int] = None,
        enabled: Optional[bool] = None,
    ):
        self._time = time_provider or time.time
        self._lock = threading.Lock()

        # Load configuration from environment or defaults
        if enabled is not None:
            self.enabled = enabled
        else:
            self.enabled = os.getenv("RAPHAEL_RATE_LIMIT_ENABLED", "true").lower() in ("1", "true", "yes")

        self.requests_limit = requests_per_minute or int(
            os.getenv("RAPHAEL_RATE_LIMIT_REQUESTS_PER_MINUTE", "60")
        )
        self.tool_calls_limit = tool_calls_per_minute or int(
            os.getenv("RAPHAEL_RATE_LIMIT_TOOL_CALLS_PER_MINUTE", "20")
        )
        self.sensitive_calls_limit = sensitive_calls_per_minute or int(
            os.getenv("RAPHAEL_RATE_LIMIT_SENSITIVE_CALLS_PER_MINUTE", "5")
        )
        self.denied_actions_max = denied_actions_max or int(
            os.getenv("RAPHAEL_RATE_LIMIT_DENIED_ACTIONS_MAX", "3")
        )
        self.denied_actions_window = denied_actions_window or int(
            os.getenv("RAPHAEL_RATE_LIMIT_DENIED_ACTIONS_WINDOW", "60")
        )
        self.denied_cooldown = denied_cooldown or int(
            os.getenv("RAPHAEL_RATE_LIMIT_DENIED_COOLDOWN", "60")
        )

        # Sliding window state: key -> deque of timestamps
        self._request_windows: Dict[str, deque[float]] = defaultdict(deque)
        self._tool_windows: Dict[str, deque[float]] = defaultdict(deque)
        self._sensitive_windows: Dict[str, deque[float]] = defaultdict(deque)
        self._denied_windows: Dict[str, deque[float]] = defaultdict(deque)
        self._cooldown_until: Dict[str, float] = {}

    def set_time_provider(self, time_provider: Callable[[], float]) -> None:
        """Inject a custom clock provider (used for deterministic unit testing without sleeps)."""
        with self._lock:
            self._time = time_provider

    def _clean_window(self, window: deque[float], now: float, window_duration: float) -> None:
        """Remove timestamps older than window_duration."""
        cutoff = now - window_duration
        while window and window[0] <= cutoff:
            window.popleft()

    def check_request_rate(self, key: str, window_seconds: float = 60.0) -> RateLimitResult:
        """Check if incoming request for key (session_id or user_id or IP) is within rate limits."""
        if not self.enabled:
            return RateLimitResult(allowed=True)

        now = self._time()

        with self._lock:
            # Check if key is currently in denied action cooldown
            if key in self._cooldown_until:
                cooldown_expiry = self._cooldown_until[key]
                if now < cooldown_expiry:
                    retry_after = max(1, int(cooldown_expiry - now))
                    return RateLimitResult(
                        allowed=False,
                        retry_after=retry_after,
                        limit_type="denied_actions_cooldown",
                        reason=f"Session is in security cooldown due to repeated denied actions. Retry in {retry_after}s.",
                    )
                else:
                    del self._cooldown_until[key]

            window = self._request_windows[key]
            self._clean_window(window, now, window_seconds)

            if len(window) >= self.requests_limit:
                oldest = window[0]
                retry_after = max(1, int(window_seconds - (now - oldest)))
                return RateLimitResult(
                    allowed=False,
                    retry_after=retry_after,
                    limit_type="requests_per_minute",
                    reason=f"Request rate limit exceeded ({self.requests_limit} req/min). Retry in {retry_after}s.",
                )

            # Record this request
            window.append(now)
            return RateLimitResult(allowed=True)

    def check_tool_rate(
        self,
        session_id: str,
        tool_name: str,
        is_sensitive: bool = False,
        window_seconds: float = 60.0,
    ) -> RateLimitResult:
        """Check if proposed tool call complies with session tool and sensitive tool limits."""
        if not self.enabled:
            return RateLimitResult(allowed=True)

        now = self._time()

        with self._lock:
            # Check general tool call limit for this session
            tool_win = self._tool_windows[session_id]
            self._clean_window(tool_win, now, window_seconds)

            if len(tool_win) >= self.tool_calls_limit:
                oldest = tool_win[0]
                retry_after = max(1, int(window_seconds - (now - oldest)))
                return RateLimitResult(
                    allowed=False,
                    retry_after=retry_after,
                    limit_type="tool_calls_limit",
                    reason=f"Tool invocation limit exceeded ({self.tool_calls_limit} calls/min). Retry in {retry_after}s.",
                )

            # Check sensitive tool call limit if resource is sensitive
            if is_sensitive:
                sens_win = self._sensitive_windows[session_id]
                self._clean_window(sens_win, now, window_seconds)

                if len(sens_win) >= self.sensitive_calls_limit:
                    oldest = sens_win[0]
                    retry_after = max(1, int(window_seconds - (now - oldest)))
                    return RateLimitResult(
                        allowed=False,
                        retry_after=retry_after,
                        limit_type="sensitive_calls_limit",
                        reason=f"Sensitive operation rate limit exceeded ({self.sensitive_calls_limit} calls/min). Retry in {retry_after}s.",
                    )

            # Record tool call
            tool_win.append(now)
            if is_sensitive:
                self._sensitive_windows[session_id].append(now)

            return RateLimitResult(allowed=True)

    def record_denied_action(self, key: str) -> Optional[int]:
        """Record a denied or blocked action. If denied threshold exceeded in window, place into cooldown.

        Returns cooldown seconds if cooldown was activated, or None.
        """
        if not self.enabled:
            return None

        now = self._time()

        with self._lock:
            denied_win = self._denied_windows[key]
            self._clean_window(denied_win, now, float(self.denied_actions_window))
            denied_win.append(now)

            if len(denied_win) >= self.denied_actions_max:
                cooldown_end = now + self.denied_cooldown
                self._cooldown_until[key] = cooldown_end
                denied_win.clear()
                return self.denied_cooldown

        return None

    def reset(self) -> None:
        """Clear all tracking state (used in test teardown)."""
        with self._lock:
            self._request_windows.clear()
            self._tool_windows.clear()
            self._sensitive_windows.clear()
            self._denied_windows.clear()
            self._cooldown_until.clear()


# Global rate limiter instance
rate_limiter = RateLimiter()
