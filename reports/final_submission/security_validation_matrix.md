# RAPHAEL — Consolidated Security Validation Matrix (Milestones 1 & 3)

Every row below is marked **PASS** strictly based on reproducible automated tests executed in the offline suite (`194 passed, 0 failed`).

| Security Property | Implementation | Validation Method | Result |
| :--- | :--- | :--- | :---: |
| **HMAC-SHA256 Token Integrity** | `_generate_signed_token` & fail-closed `_verify_token_signature` (`confirmation.py`) | `test_hmac_signature_tampering_rejected`, `test_b10_invalid_token_handling_fails_closed` | **PASS** |
| **Token Replay Prevention** | Atomic `_CHALLENGE_LOCK`, `used=True`, terminal DB status check (`CONSUMED`/`EXECUTED`/`FAILED`) | `test_b2_token_replay_attack_rejected`, `test_d_executed_and_rejected_approvals_cannot_replay_after_restart` | **PASS** |
| **Parameter Tampering Prevention** | `canonical_action_id` + exact parameter equality check (`confirmation.py`) | `test_b3_parameter_tampering_rejected`, `test_b9_approval_parameter_integrity` | **PASS** |
| **Session & User Binding** | Constant-time `secrets.compare_digest` on `session_id` and mandatory `user_id` | `test_b4_session_binding_enforced`, `test_b5_user_binding_enforced_including_omitted_and_execute` | **PASS** |
| **Token Expiration** | Configurable TTL (`RAPHAEL_APPROVAL_TTL_SECONDS`) + injectable clock `_now()` | `test_b6_expired_token_with_injectable_clock`, `test_approval_expiration_fails_closed` | **PASS** |
| **Token Revocation** | `reject_action` & `revoke_token` populate `_REVOKED_TOKENS` and persist `REJECTED` | `test_b7_revoked_token_rejected_immediately` | **PASS** |
| **Concurrent Single-Use Execution** | `_CHALLENGE_LOCK` + `SecurityStorage.transition_approval_status` | `test_b8_concurrent_execution_atomic_single_use`, `test_m3_sqlite_schema_version_and_concurrent_transitions` | **PASS** |
| **Persistent Approval & Audit State** | SQLite WAL (`app/database/storage.py`) with `schema_version=1` | `test_session_state_survives_restart`, `test_audit_event_persistence_and_masking` | **PASS** |
| **Fail-Closed Behavior** | Storage/behavioral/output exceptions fail closed; non-3-part tokens rejected | `test_storage_failures_fail_safely`, `test_inspect_output_fail_closed_on_error` | **PASS** |
| **JWT Validation** | `PyJWT` HS256 check of signature, `exp`, `iss`, `aud`, `sub`, `role` (`app/security/auth.py`) | `test_m3_auth_missing_token_rejected_in_jwt_mode`, `test_m3_auth_invalid_signature_rejected`, `test_m3_auth_expired_token_rejected`, `test_m3_auth_wrong_issuer_and_audience_rejected` | **PASS** |
| **Identity Impersonation Prevention** | Rejects mismatched `user_id` in request body & disabled `dev` mode in `production` | `test_m3_auth_user_impersonation_and_role_manipulation_blocked`, `test_m3_dev_auth_disabled_in_production_mode` | **PASS** |
| **RBAC Enforcement** | `USER`/`OPERATOR`/`ADMIN` permissions + self-approval block (`app/security/rbac.py`) | `test_m3_rbac_admin_endpoint_restricted`, `test_m3_rbac_user_cannot_approve_or_self_approve_and_cannot_access_db_tool` | **PASS** |
| **Production Config Validation** | `validate_startup_config()` fails securely on missing secrets (`app/config.py`) | `test_m3_production_config_fails_securely_on_missing_secrets_or_dev_auth` | **PASS** |
| **Request Size & Security Headers** | `security_headers_and_size_limit_middleware` (`413`, `nosniff`, `DENY`, `no-store`) | `test_m3_api_security_headers_oversized_payload_and_health_probes` | **PASS** |
| **Sensitive Data Masking & Audit** | `mask_sensitive_data` (`audit.py`) + Point A/B DLP (`output_firewall.py`) | `test_sensitive_parameters_masked_in_approval_inspection`, `test_g_output_firewall_point_a_vs_point_b_and_provenance` | **PASS** |
