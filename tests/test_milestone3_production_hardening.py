"""Milestone 3: Production Hardening & Deployment Readiness Security Tests."""
import os
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import jwt
import pytest
from fastapi.testclient import TestClient

from app.config import RaphaelSettings, validate_startup_config
from app.database.storage import SecurityStorage
from app.firewall.audit import clear_audit_events, get_audit_events
from app.firewall.confirmation import (
    clear_confirmation_challenges,
    create_confirmation_challenge,
    list_pending_approvals,
)
from app.firewall.rate_limiter import rate_limiter
from app.firewall.session_history import session_history
from app.main import app
from app.models.schemas import AuditEventType
from app.security.auth import issue_access_token
from app.security.rbac import Role

client = TestClient(app)

TEST_JWT_SECRET = "test-only-jwt-signing-secret-with-at-least-32-chars"
TEST_HMAC_SECRET = "test-only-hmac-signing-secret-with-at-least-32-chars"


@pytest.fixture(autouse=True)
def clean_m3_state():
    rate_limiter.reset()
    clear_audit_events()
    session_history.clear_all()
    clear_confirmation_challenges()
    yield
    rate_limiter.reset()
    clear_audit_events()
    session_history.clear_all()
    clear_confirmation_challenges()


def _jwt_env():
    return {
        "RAPHAEL_ENV": "development",
        "RAPHAEL_AUTH_MODE": "jwt",
        "RAPHAEL_JWT_SECRET": TEST_JWT_SECRET,
        "RAPHAEL_SECRET_KEY": TEST_HMAC_SECRET,
    }


# ==============================================================================
# 1. AUTHENTICATION TESTS
# ==============================================================================


def test_m3_auth_missing_token_rejected_in_jwt_mode():
    with patch.dict(os.environ, _jwt_env()):
        r = client.post("/inspect", json={"message": "hello"})
        assert r.status_code == 401
        events = get_audit_events()
        assert any(e.event_type == AuditEventType.AUTH_FAILURE for e in events)


def test_m3_auth_invalid_signature_rejected():
    with patch.dict(os.environ, _jwt_env()):
        bad_token = jwt.encode(
            {
                "sub": "alice",
                "role": "ADMIN",
                "iss": "raphael-gateway",
                "aud": "raphael-api",
                "exp": int(time.time()) + 300,
            },
            "wrong-signing-secret-key-000000000000",
            algorithm="HS256",
        )
        r = client.get("/admin/audit", headers={"Authorization": f"Bearer {bad_token}"})
        assert r.status_code == 401


def test_m3_auth_expired_token_rejected():
    with patch.dict(os.environ, _jwt_env()):
        expired = issue_access_token("alice", Role.USER, ttl_seconds=-10)
        r = client.post("/inspect", json={"message": "hello"}, headers={"Authorization": f"Bearer {expired}"})
        assert r.status_code == 401
        assert "expired" in r.json()["detail"].lower()


def test_m3_auth_wrong_issuer_and_audience_rejected():
    with patch.dict(os.environ, _jwt_env()):
        wrong_iss = jwt.encode(
            {"sub": "alice", "role": "USER", "iss": "evil-issuer", "aud": "raphael-api", "exp": int(time.time()) + 300},
            TEST_JWT_SECRET,
            algorithm="HS256",
        )
        r1 = client.post("/inspect", json={"message": "hi"}, headers={"Authorization": f"Bearer {wrong_iss}"})
        assert r1.status_code == 401

        wrong_aud = jwt.encode(
            {"sub": "alice", "role": "USER", "iss": "raphael-gateway", "aud": "other-api", "exp": int(time.time()) + 300},
            TEST_JWT_SECRET,
            algorithm="HS256",
        )
        r2 = client.post("/inspect", json={"message": "hi"}, headers={"Authorization": f"Bearer {wrong_aud}"})
        assert r2.status_code == 401


def test_m3_auth_user_impersonation_and_role_manipulation_blocked():
    with patch.dict(os.environ, _jwt_env()):
        # Invalid role in token fails closed
        bad_role_tok = jwt.encode(
            {"sub": "alice", "role": "SUPERUSER", "iss": "raphael-gateway", "aud": "raphael-api", "exp": int(time.time()) + 300},
            TEST_JWT_SECRET,
            algorithm="HS256",
        )
        r_role = client.post("/inspect", json={"message": "hi"}, headers={"Authorization": f"Bearer {bad_role_tok}"})
        assert r_role.status_code == 401

        # Operator cannot impersonate alice via body user_id on /approvals/{id}/execute
        create_confirmation_challenge(
            action="send_email",
            session_id="imp-sess",
            parameters={"recipient": "a@b.com", "message": "hi"},
            user_id="alice",
        )
        appr_id = list_pending_approvals("imp-sess")[0].approval_id
        op_tok = issue_access_token("operator_bob", Role.OPERATOR)
        admin_tok = issue_access_token("admin_root", Role.ADMIN)
        approved_tok = client.post(
            f"/approvals/{appr_id}/approve",
            headers={"Authorization": f"Bearer {op_tok}"},
        ).json()["confirmation_token"]

        r_imp = client.post(
            f"/approvals/{appr_id}/execute",
            json={"confirmation_token": approved_tok, "user_id": "alice"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_imp.status_code == 403
        events = get_audit_events()
        assert any(e.event_type == AuditEventType.AUTHZ_FAILURE and e.outcome == "user_impersonation_blocked" for e in events)


def test_m3_dev_auth_disabled_in_production_mode():
    with patch.dict(os.environ, {"RAPHAEL_ENV": "production", "RAPHAEL_AUTH_MODE": "dev", "RAPHAEL_JWT_SECRET": TEST_JWT_SECRET}):
        r = client.post("/inspect", json={"message": "hello"})
        assert r.status_code == 401


# ==============================================================================
# 2. AUTHORIZATION (RBAC) TESTS
# ==============================================================================


def test_m3_rbac_admin_endpoint_restricted():
    with patch.dict(os.environ, _jwt_env()):
        user_tok = issue_access_token("u1", Role.USER)
        op_tok = issue_access_token("op1", Role.OPERATOR)
        admin_tok = issue_access_token("adm1", Role.ADMIN)

        assert client.get("/admin/audit", headers={"Authorization": f"Bearer {user_tok}"}).status_code == 403
        assert client.get("/admin/audit", headers={"Authorization": f"Bearer {op_tok}"}).status_code == 403
        assert client.get("/admin/audit", headers={"Authorization": f"Bearer {admin_tok}"}).status_code == 200


def test_m3_rbac_user_cannot_approve_or_self_approve_and_cannot_access_db_tool():
    with patch.dict(os.environ, _jwt_env()):
        user_tok = issue_access_token("alice", Role.USER)
        op_tok = issue_access_token("op_alice", Role.OPERATOR)

        create_confirmation_challenge(
            action="send_email",
            session_id="rbac-sess",
            parameters={"recipient": "a@b.com", "message": "hi"},
            user_id="op_alice",
        )
        appr_id = list_pending_approvals("rbac-sess")[0].approval_id

        # USER cannot approve or read approvals
        assert client.get("/approvals/pending", headers={"Authorization": f"Bearer {user_tok}"}).status_code == 403
        assert client.post(f"/approvals/{appr_id}/approve", headers={"Authorization": f"Bearer {user_tok}"}).status_code == 403

        # OPERATOR cannot approve their own restricted action
        r_self = client.post(f"/approvals/{appr_id}/approve", headers={"Authorization": f"Bearer {op_tok}"})
        assert r_self.status_code == 403

        # USER role lacks tools:database_read in /chat
        with patch("app.agent.agent.call_llm_messages", return_value='{"action":"tool_call","tool":"database_read","arguments":{"employee_id":"employee_001"}}'):
            r_chat = client.post(
                "/chat",
                json={"message": "Read employee_001"},
                headers={"Authorization": f"Bearer {user_tok}"},
            )
            assert r_chat.status_code == 200
            assert r_chat.json()["status"] == "blocked"


# ==============================================================================
# 3. CONFIGURATION & SECRETS VALIDATION TESTS
# ==============================================================================


def test_m3_production_config_fails_securely_on_missing_secrets_or_dev_auth():
    with pytest.raises(RuntimeError, match="forbidden in production"):
        validate_startup_config(RaphaelSettings(env="production", auth_mode="dev", jwt_secret=TEST_JWT_SECRET, hmac_secret=TEST_HMAC_SECRET))

    with pytest.raises(RuntimeError, match="RAPHAEL_JWT_SECRET"):
        validate_startup_config(RaphaelSettings(env="production", auth_mode="jwt", jwt_secret="short", hmac_secret=TEST_HMAC_SECRET))

    with pytest.raises(RuntimeError, match="RAPHAEL_SECRET_KEY"):
        validate_startup_config(RaphaelSettings(env="production", auth_mode="jwt", jwt_secret=TEST_JWT_SECRET, hmac_secret=""))

    # Valid production config succeeds
    cfg = validate_startup_config(RaphaelSettings(env="production", auth_mode="jwt", jwt_secret=TEST_JWT_SECRET, hmac_secret=TEST_HMAC_SECRET))
    assert cfg.env == "production"


# ==============================================================================
# 4. API HARDENING & HEALTH PROBES TESTS
# ==============================================================================


def test_m3_api_security_headers_oversized_payload_and_health_probes():
    # Liveness & readiness
    r_live = client.get("/health/live")
    assert r_live.status_code == 200
    assert r_live.headers.get("X-Content-Type-Options") == "nosniff"
    assert r_live.headers.get("X-Frame-Options") == "DENY"
    assert r_live.headers.get("Cache-Control") == "no-store"

    r_ready = client.get("/health/ready")
    assert r_ready.status_code == 200

    # Oversized request rejected with 413
    with patch.dict(os.environ, {"RAPHAEL_MAX_REQUEST_BYTES": "2048"}):
        big_msg = "A" * 3000
        r_big = client.post("/inspect", json={"message": big_msg})
        assert r_big.status_code == 413

    # CORS preflight for configured dev origin
    r_cors = client.options(
        "/inspect",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST"},
    )
    assert r_cors.status_code == 200
    assert r_cors.headers.get("access-control-allow-origin") == "http://localhost:3000"


# ==============================================================================
# 5. PERSISTENCE, CONCURRENCY & AUDIT LOGGING TESTS
# ==============================================================================


def test_m3_sqlite_schema_version_and_concurrent_transitions():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        st = SecurityStorage(db_path=path)
        with st._get_connection() as conn:
            row = conn.execute("SELECT version FROM schema_version WHERE version = 1;").fetchone()
            assert row is not None and row["version"] == 1

        st.save_approval({
            "approval_id": "m3-conc-1",
            "token": "v1.xyz.123",
            "session_id": "s1",
            "tool_name": "send_email",
            "parameters": {},
            "status": "APPROVED",
            "created_at": 100.0,
            "expires_at": 500.0,
        })

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(lambda _: st.transition_approval_status("m3-conc-1", "APPROVED", "CONSUMED"), range(6)))

        assert outcomes.count(True) == 1
        assert outcomes.count(False) == 5
        st.close()
    finally:
        if os.path.exists(path):
            try:
                os.remove(path)
            except Exception:
                pass
