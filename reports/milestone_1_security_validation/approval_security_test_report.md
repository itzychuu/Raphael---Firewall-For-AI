# RAPHAEL — Approval Security Test Report (Stage B)

All 10 Stage B security validation tests were implemented in [`tests/test_milestone1_security_validation.py`](file:///d:/RAPHAEL/tests/test_milestone1_security_validation.py) and executed against the hardened `app/firewall/confirmation.py` and `/approvals/*` endpoints.

| Test | Attack / Scenario | Expected Behavior | Actual Behavior | Result |
| :--- | :--- | :--- | :--- | :---: |
| **Test 1** (`test_b1_normal_approval_execution_lifecycle`) | Normal `PENDING → APPROVED → EXECUTED` flow for mock `send_email` | Executes mock tool once with exact params (`simulated: True`), transitions to `EXECUTED`, logs audit event | Executed once with exact params, `simulated: True`, `EXECUTED` persisted, audit logged | **PASS** |
| **Test 2** (`test_b2_token_replay_attack_rejected`) | Replay same token via `/execute` and `validate_and_consume_challenge` | Second execution rejected (`409` / `False`), tool called once | Rejected with `409 Conflict` and `False`; `email_spy.call_count == 1` | **PASS** |
| **Test 3** (`test_b3_parameter_tampering_rejected`) | Modify `recipient`, `subject`, `message`, `action`, or add `bcc` | All 5 tampered variants rejected; original succeeds once | All 5 rejected (`False`); original succeeded once | **PASS** |
| **Test 4** (`test_b4_session_binding_enforced`) | Redeem `sess-A` token in `sess-B` or `None` | Cross-session and unbound attempts rejected | Both rejected (`False`) | **PASS** |
| **Test 5** (`test_b5_user_binding_enforced_including_omitted_and_execute`) | Redeem `alice` token as `bob` or `user_id=None`; execute as `bob` | Cross-user and omitted-user attempts rejected (`False` / `403`) | Rejected in `validate_and_consume_challenge` and `execute_approved_action` (`403`) | **PASS** |
| **Test 6** (`test_b6_expired_token_with_injectable_clock`) | Advance injectable clock past `60s` TTL | Expired approval cannot execute (`400`) or validate | Rejected (`400`, `"expired"`) and `False` | **PASS** |
| **Test 7** (`test_b7_revoked_token_rejected_immediately`) | Reject approval via `reject_action` then attempt execution | Immediately revoked; execution rejected (`400`) | Rejected (`False` and `400`) | **PASS** |
| **Test 8** (`test_b8_concurrent_execution_atomic_single_use`) | 8 concurrent threads race `execute_approved_action` on same token | At most 1 succeeds; `email_spy.call_count == 1` | Exactly 1 succeeded; 7 failed closed; `call_count == 1` | **PASS** |
| **Test 9** (`test_b9_approval_parameter_integrity`) | Key reordering, value mutation, default subject, empty/`None` params | Deterministic hash for equivalent inputs; distinct hash for changes | Deterministic & collision-free across all cases | **PASS** |
| **Test 10** (`test_b10_invalid_token_handling_fails_closed`) | Empty, unsigned, 2-part, bad version (`v999`), missing token, unknown ID | Fail closed without leaking internals | All rejected (`False` / `400` / `404`) | **PASS** |

## Remaining Limitations
- `SecurityContext` remains a prototype identity model without external OAuth2/JWT verification; `user_id` is currently passed in request/context rather than verified from an external IdP.
