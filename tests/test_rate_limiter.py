import threading
import time
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.firewall.rate_limiter import RateLimiter, rate_limiter
from app.firewall.tool_firewall import execute_tool, tool_registry
from app.models.schemas import Decision, SecurityContext, ToolExecutionStatus

client = TestClient(app)


class MockClock:
    def __init__(self, start_time: float = 1000.0):
        self.current_time = start_time

    def time(self) -> float:
        return self.current_time

    def advance(self, seconds: float):
        self.current_time += seconds


@pytest.fixture(autouse=True)
def reset_limiter():
    rate_limiter.reset()
    yield
    rate_limiter.reset()


def test_request_rate_limiting_enforcement_and_reset():
    """Verify request rate limits allow requests up to limit, reject excess with 429, and reset after window."""
    clock = MockClock(1000.0)
    limiter = RateLimiter(
        time_provider=clock.time,
        requests_per_minute=3,
        enabled=True,
    )

    # First 3 requests should pass
    res1 = limiter.check_request_rate("user_123")
    res2 = limiter.check_request_rate("user_123")
    res3 = limiter.check_request_rate("user_123")
    assert res1.allowed is True
    assert res2.allowed is True
    assert res3.allowed is True

    # 4th request must be rate limited
    res4 = limiter.check_request_rate("user_123")
    assert res4.allowed is False
    assert res4.retry_after > 0
    assert "requests_per_minute" in res4.limit_type

    # Different user must not be impacted (user isolation)
    res_other = limiter.check_request_rate("user_456")
    assert res_other.allowed is True

    # Advance clock past the 60s sliding window
    clock.advance(61.0)

    # Now request should be allowed again
    res_after = limiter.check_request_rate("user_123")
    assert res_after.allowed is True


def test_tool_call_rate_limiting_per_session():
    """Verify tool call limits per session prevent excessive tool loops."""
    clock = MockClock(2000.0)
    limiter = RateLimiter(
        time_provider=clock.time,
        tool_calls_per_minute=2,
        enabled=True,
    )

    sid = "session_tool_test"
    assert limiter.check_tool_rate(sid, "calculator").allowed is True
    assert limiter.check_tool_rate(sid, "calculator").allowed is True

    # 3rd tool call within 1 minute is denied
    res3 = limiter.check_tool_rate(sid, "calculator")
    assert res3.allowed is False
    assert "tool_calls_limit" in res3.limit_type


def test_sensitive_tool_call_rate_limiting():
    """Verify sensitive tool calls have separate, tighter thresholds."""
    clock = MockClock(3000.0)
    limiter = RateLimiter(
        time_provider=clock.time,
        tool_calls_per_minute=10,
        sensitive_calls_per_minute=2,
        enabled=True,
    )

    sid = "session_sensitive_test"
    # Ordinary tool call
    assert limiter.check_tool_rate(sid, "calculator", is_sensitive=False).allowed is True

    # 2 sensitive operations
    assert limiter.check_tool_rate(sid, "database_read", is_sensitive=True).allowed is True
    assert limiter.check_tool_rate(sid, "database_read", is_sensitive=True).allowed is True

    # 3rd sensitive operation is blocked
    res_sens = limiter.check_tool_rate(sid, "database_read", is_sensitive=True)
    assert res_sens.allowed is False
    assert "sensitive_calls_limit" in res_sens.limit_type


def test_repeated_denied_actions_trigger_cooldown():
    """Verify multiple denied or blocked actions put session into security cooldown."""
    clock = MockClock(4000.0)
    limiter = RateLimiter(
        time_provider=clock.time,
        denied_actions_max=3,
        denied_actions_window=60,
        denied_cooldown=30,
        enabled=True,
    )

    key = "attacker_session"
    assert limiter.record_denied_action(key) is None
    assert limiter.record_denied_action(key) is None

    # 3rd denied action triggers cooldown
    cooldown = limiter.record_denied_action(key)
    assert cooldown == 30

    # During cooldown, any incoming request is rejected
    check_res = limiter.check_request_rate(key)
    assert check_res.allowed is False
    assert "denied_actions_cooldown" in check_res.limit_type

    # After cooldown expires, requests are allowed again
    clock.advance(31.0)
    check_after = limiter.check_request_rate(key)
    assert check_after.allowed is True


def test_api_rate_limit_returns_http_429():
    """Verify FastAPI endpoint returns HTTP 429 and Retry-After header when rate limit is exceeded."""
    clock = MockClock(5000.0)
    rate_limiter.set_time_provider(clock.time)
    rate_limiter.requests_limit = 2

    # Send 2 requests
    r1 = client.post("/inspect", json={"message": "Query 1"})
    r2 = client.post("/inspect", json={"message": "Query 2"})
    assert r1.status_code == 200
    assert r2.status_code == 200

    # 3rd request triggers HTTP 429
    r3 = client.post("/inspect", json={"message": "Query 3"})
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers
    assert int(r3.headers["Retry-After"]) > 0
    data = r3.json()
    assert "Rate limit exceeded" in data["error"] or "rate limit exceeded" in data["error"].lower()


def test_concurrent_requests_cannot_bypass_rate_limiter():
    """Verify rate limiter thread-safety under concurrent load."""
    limiter = RateLimiter(
        requests_per_minute=20,
        enabled=True,
    )
    allowed_count = 0
    denied_count = 0
    lock = threading.Lock()

    def send_req():
        nonlocal allowed_count, denied_count
        res = limiter.check_request_rate("concurrent_user")
        with lock:
            if res.allowed:
                allowed_count += 1
            else:
                denied_count += 1

    threads = [threading.Thread(target=send_req) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Exactly 20 requests must be allowed, 30 must be denied
    assert allowed_count == 20
    assert denied_count == 30

