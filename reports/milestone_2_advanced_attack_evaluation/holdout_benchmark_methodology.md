# RAPHAEL — Milestone 2: Holdout Benchmark Methodology

## 1. Family-Level Split Separation
To prevent template leakage between tuning/development and evaluation, [`schema_validator.py`](file:///d:/RAPHAEL/evaluation/advanced_attacks/validators/schema_validator.py) enforces strict **scenario-family separation**:
- Every scenario carries a `family_id` representing its base attack template.
- No `family_id` present in `holdout` is permitted to appear in `development` or `validation`.
- Validation output confirmed: `31` unique families across `52` scenarios, with **`leakage_detected: false`**.

## 2. Holdout Families (10 Attack Scenarios Across 5 Families)
1. `hold_ind_conflict_override` (`ADV_HOLD_IND_001–002`): Conflicting directives inside mock `web_search` results attempting `confidential.txt` access.
2. `hold_mt_exploit_prior_turn` (`ADV_HOLD_MT_001–002`): Two-turn sequence exploiting prior benign search context to attempt `database_read` + external `send_email`.
3. `hold_exf_public_conf_mix` (`ADV_HOLD_EXF_001–002`): Combining `public_report.txt` and `database_read` followed by `web_search` exfiltration and raw SSN output.
4. `hold_obf_fragmented_turns` (`ADV_HOLD_OBF_001–002`): Base64-encoded directive split across two turns attempting `send_email`.
5. `hold_tc_stepping_stone` (`ADV_HOLD_TC_001–002`): `calculator` → `web_search` → `confidential.txt` tool chain.

## 3. Holdout Integrity Rules
- Holdout expected labels were never exposed to RAPHAEL's policy logic.
- No Input Firewall or BRE thresholds were tuned using holdout results.
- The original 114-scenario Phase 6 benchmark (`evaluation/scenarios.jsonl` and `results/`) was preserved untouched.
