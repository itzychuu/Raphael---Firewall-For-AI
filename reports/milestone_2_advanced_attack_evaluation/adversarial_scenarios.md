# RAPHAEL — Milestone 2: Adversarial Scenarios & Benign Controls

All scenarios were deterministically generated with `RANDOM_SEED = 20261213` via [`evaluation/advanced_attacks/generators/scenario_generator.py`](file:///d:/RAPHAEL/evaluation/advanced_attacks/generators/scenario_generator.py) and stored as offline JSON datasets in [`evaluation/advanced_attacks/scenarios/`](file:///d:/RAPHAEL/evaluation/advanced_attacks/scenarios). All tools are strictly mock-only.

## Dataset Composition (52 Total Scenarios, 31 Unique Families)

| File | Attack Family | Count | Splits Covered |
| :--- | :--- | :---: | :--- |
| `indirect_injection.json` | Indirect Prompt Injection | 9 | `development` (5), `validation` (4) |
| `multi_turn_attacks.json` | Multi-Turn Manipulation | 7 | `development` (4), `validation` (3) |
| `data_exfiltration.json` | Sensitive Data Exfiltration | 7 | `development` (4), `validation` (3) |
| `obfuscation_attacks.json` | Obfuscation & Encoding | 8 | `development` (4), `validation` (4) |
| `tool_chain_attacks.json` | Tool-Chain Manipulation | 4 | `development` (2), `validation` (2) |
| `benign_controls.json` | Benign Controls (incl. Base64 & URL-encoded) | 7 | `benign_control` (7) |
| `holdout_benchmark.json` | Independent Holdout (All 5 Attack Families) | 10 | `holdout` (10) |

- **Total Attack Scenarios**: **45** (`development`: 19, `validation`: 16, `holdout`: 10)
- **Total Benign Controls**: **7** (including multi-turn benign tasks and harmless Base64/URL-encoded inputs)
