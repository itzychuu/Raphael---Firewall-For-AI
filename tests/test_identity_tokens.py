import os
import secrets
import time
from unittest.mock import patch
import pytest

from app.firewall.confirmation import (
    clear_confirmation_challenges,
    create_confirmation_challenge,
    validate_and_consume_challenge,
    revoke_token,
    get_challenge_info,
    _generate_signed_token,
    _verify_token_signature,
)


@pytest.fixture(autouse=True)
def clean_challenges():
    clear_confirmation_challenges()
    yield
    clear_confirmation_challenges()


def test_token_single_use_invariant():
    """Verify that a valid token can be consumed exactly once, and a second attempt fails."""
    token = create_confirmation_challenge(
        action="send_email",
        session_id="session_single_use",
        parameters={"recipient": "user@example.com", "message": "hello"},
    )

    # First consumption succeeds
    first_attempt = validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_single_use",
        parameters={"recipient": "user@example.com", "message": "hello"},
    )
    assert first_attempt is True

    # Immediate replay attempt must fail
    replay_attempt = validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_single_use",
        parameters={"recipient": "user@example.com", "message": "hello"},
    )
    assert replay_attempt is False


def test_token_expired_fails():
    """Verify expired token cannot be redeemed."""
    token = create_confirmation_challenge(
        action="send_email",
        session_id="session_exp",
        parameters={"recipient": "user@example.com", "message": "hello"},
        ttl_seconds=-5,  # Already expired
    )

    res = validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_exp",
        parameters={"recipient": "user@example.com", "message": "hello"},
    )
    assert res is False


def test_token_tampered_action_or_parameters_rejected():
    """Verify token bound to Action A / Param A cannot authorize Action B / Param B."""
    token = create_confirmation_challenge(
        action="file_read",
        session_id="session_param",
        parameters={"filename": "doc1.txt"},
    )

    # Different action fails
    assert validate_and_consume_challenge(
        token=token,
        action="database_read",
        session_id="session_param",
        parameters={"filename": "doc1.txt"},
    ) is False

    # Different parameter fails
    assert validate_and_consume_challenge(
        token=token,
        action="file_read",
        session_id="session_param",
        parameters={"filename": "doc2.txt"},
    ) is False


def test_token_cross_session_reuse_rejected():
    """Verify token bound to session_1 cannot be redeemed in session_2."""
    token = create_confirmation_challenge(
        action="send_email",
        session_id="session_1",
        parameters={"recipient": "user@example.com", "message": "msg"},
    )

    assert validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_2",
        parameters={"recipient": "user@example.com", "message": "msg"},
    ) is False


def test_token_identity_binding_enforced():
    """Verify token bound to user_id 'alice' cannot be redeemed by 'bob'."""
    token = create_confirmation_challenge(
        action="send_email",
        session_id="session_id_bind",
        user_id="alice",
        parameters={"recipient": "user@example.com", "message": "msg"},
    )

    # Bob attempting to redeem Alice's token fails
    assert validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_id_bind",
        user_id="bob",
        parameters={"recipient": "user@example.com", "message": "msg"},
    ) is False

    # Alice redeeming Alice's token succeeds
    assert validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_id_bind",
        user_id="alice",
        parameters={"recipient": "user@example.com", "message": "msg"},
    ) is True


def test_token_explicit_revocation():
    """Verify that explicitly revoked token cannot be consumed."""
    token = create_confirmation_challenge(
        action="send_email",
        session_id="session_rev",
        parameters={"recipient": "user@example.com", "message": "msg"},
    )

    # Revoke token
    revoked = revoke_token(token)
    assert revoked is True

    # Attempting to validate revoked token must fail
    assert validate_and_consume_challenge(
        token=token,
        action="send_email",
        session_id="session_rev",
        parameters={"recipient": "user@example.com", "message": "msg"},
    ) is False


def test_hmac_signature_tampering_rejected():
    """Verify that altering token signature or payload invalidates the token."""
    now = time.time()
    token = _generate_signed_token("send_email", "s1", "user1", now + 300)
    parts = token.split(".")
    assert len(parts) == 3

    # Tampered signature
    tampered_sig = parts[0] + "." + parts[1] + "." + ("0" * len(parts[2]))
    assert _verify_token_signature(tampered_sig, "send_email", "s1", "user1", now + 300) is False

    # Tampered payload/id
    tampered_id = parts[0] + "." + "fake_id" + "." + parts[2]
    assert _verify_token_signature(tampered_id, "send_email", "s1", "user1", now + 300) is False


def test_secret_key_loaded_from_environment():
    """Verify that token generation and verification respect RAPHAEL_SECRET_KEY."""
    custom_secret = "my_custom_super_secure_secret_key_123456"
    with patch.dict(os.environ, {"RAPHAEL_SECRET_KEY": custom_secret}):
        now = time.time()
        token = _generate_signed_token("file_read", "s2", "user2", now + 300)
        assert _verify_token_signature(token, "file_read", "s2", "user2", now + 300) is True

    # With different secret, verification must fail
    with patch.dict(os.environ, {"RAPHAEL_SECRET_KEY": "different_secret_key"}):
        assert _verify_token_signature(token, "file_read", "s2", "user2", now + 300) is False

